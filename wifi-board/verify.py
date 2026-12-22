#!/usr/bin/env python3
"""Run actual ARM firmware objects and the ARMNT image against instrumented hardware models."""
from collections import Counter
import ctypes
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC, UC_ARM_REG_LR,
                               UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP)

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OUT = ROOT/'build/windows-avwifi-15035/wifi-board'
sys.path.insert(0, str(ROOT/'windows-desktop/sdmmc3-driver'))
import test_driver as sd

CAR, GPIO, APB, PMC, SD = 0x60006000, 0x6000d000, 0x70000000, 0x7000e400, 0x700b0000
MASK, DELAY, STOP, RESULT = 0xffffffff, 0x810000, 0x810010, 0x820000


class Result(ctypes.LittleEndianStructure):
    _fields_ = ([(k,ctypes.c_uint32) for k in 'step last_command last_argument interrupt_status response ocr common_cis fn1_cis fn2_cis'.split()]
                + [(k,ctypes.c_uint16) for k in 'manufacturer product fn1_manufacturer fn1_product fn2_manufacturer fn2_product'.split()]
                + [(k,ctypes.c_uint8) for k in 'functions cccr io_ready cmd52_value cmd53_value wow_level irq_enable irq_pending wow_seen_high dat1_irq_seen'.split()]
                + [(k,ctypes.c_uint32) for k in 'present_state probe_status restore_status'.split()])


class CardMmio:
    """Register and SDIO card behavior shared by standalone and U-Boot runners."""
    def __init__(self, u, scenario):
        self.uc = u
        self.scenario = scenario
        self.mmio = {}
        self.commands = Counter()
        self.powers = []
        self.fifo_read = 0
        self.card = {}
        for va, size in [(CAR,4096),(GPIO,4096),(APB,0x4000),(PMC & ~4095,4096),(SD,4096)]:
            u.mem_map(va,size)
            u.hook_add(UC_HOOK_MEM_READ,self.read,begin=va,end=va+size-1)
            u.hook_add(UC_HOOK_MEM_WRITE,self.write,begin=va,end=va+size-1)
        self.mmio[PMC+0x1c4] = 2
        self.mmio[PMC+0x1c8] = 7
        self.mmio[PMC+0x20] = 0
        self.mmio[GPIO+0x600] = 0xff
        self.mmio[GPIO+0x604] = 0xf3
        self.mmio[GPIO+0x52c] = 0x43
        self.mmio[GPIO+0x530] = 0x20 if scenario != 'quiet' else 0
        self.card[0] = 0x32
        for fn, ptr in [(0,0x1000),(1,0x1100),(2,0x1200)]:
            for i in range(3): self.card[fn*256+9+i] = (ptr >> (8*i)) & 255
            # Deliberately invented product values, unique for common vs. F1 CIS.
            tuples = {0:[0,0x15,2,0x41,0x42,0x20,4,0xd0,2,0xef,0xbe,0xff],
                      1:[0x20,4,0xd0,2,0xce,0xfa,0xff],2:[0xff]}[fn]
            if scenario == 'bad_cis' and not fn: tuples = [0x20,2,0xd0,2,0xff]
            self.card.update({ptr+i:b for i,b in enumerate(tuples)})
        self.card[2] = self.card[3] = self.card[4] = 0
        self.card[5] = 0 if scenario == 'quiet' else 2

    def read(self,u,access,addr,width,value,_):
        val = self.mmio.get(addr,0)
        if addr == SD+0x20: self.fifo_read += 1
        u.mem_write(addr,(val & ((1 << (8*width))-1)).to_bytes(width,'little'))

    def write(self,u,access,a,n,v,_):
        m = self.mmio
        if GPIO <= a < GPIO+0x700 and (a-GPIO) % 256 >= 128:
            target = a-128
            mask = (v >> 8) & 255
            m[target] = (m.get(target,0) & ~mask) | (v & mask)
            if a == GPIO+0x5ac: self.powers.append(m[target] >> 7)
        elif a in (CAR+0x300,CAR+0x304,CAR+0x320):
            target = CAR+(0x10 if a == CAR+0x320 else 4)
            m[target] = (m.get(target,0) & ~v) if a == CAR+0x304 else (m.get(target,0) | v)
        elif a == PMC+0x1c0 and self.scenario != 'dpd_stuck': m[PMC+0x1c4] &= ~2
        elif a == SD+0x2f: m[a] = 0
        elif a == SD+0x2c: m[a] = v | (2 if v & 1 else 0)
        elif a == SD+0x30: m[a] = m.get(a,0) & ~v
        elif a == SD+0xc:
            assert n == 4 and self.powers[-1] == 1 and m[SD+0x2c] & 7 == 7
            self.command(v)
        else: m[a] = v

    def command(self,launch):
        m = self.mmio
        cmd, flags, mode = launch >> 24, (launch >> 16) & 255, launch & 0xffff
        arg = m.get(SD+8,0)
        self.commands[cmd] += 1
        response, status = 0, 1
        if cmd == 5:
            assert flags == 2 and mode == 0
            if self.scenario == 'no_card': status = 0x18000
            else: response = (0xa0ff8000 if arg else 0x20ff8000)
        elif cmd == 3: response = 0x12340000
        elif cmd == 7:
            assert arg == 0x12340000 and flags == 0x1b
            status |= 2
        elif cmd in (52,53):
            fn, reg = (arg >> 28) & 7, (arg >> 9) & 0x1ffff
            if cmd == 52:
                assert flags == 0x1a and not mode
                if fn:
                    assert fn == 1 and reg == 0x1000a and self.card[3] & 2
                    response = 0x80
                elif arg >> 31:
                    self.card[reg] = arg & 255
                    if reg == 2: self.card[3] = self.card[2]
                else: response = self.card.get(reg,0xff)
                if reg == 5 and self.card[4] & 3 == 3 and response: status |= 0x100
            else:
                assert (fn,reg,arg & 511,flags,mode,m[SD+4]) == (1,0x1000a,1,0x3a,0x10,0x10001)
                if self.scenario == 'r5': response = 0x0800
                m[SD+0x20] = 0x7f if self.scenario == 'mismatch' else 0x80
                status |= 0x22
        else: assert cmd == 0 and flags == 0
        m[SD+0x10] = response
        m[SD+0x30] = m.get(SD+0x30,0) | status


def attach_mmio(uc, scenario):
    """Install the five board MMIO ranges on an existing Unicorn ARM instance."""
    return CardMmio(uc, scenario)


class CardModel(CardMmio):
    """Standalone probe runner with its own ELF, stack, result buffer and delay hook."""
    def __init__(self, arm_image, scenario):
        u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        u.reg_write(UC_ARM_REG_C1_C0_2, u.reg_read(UC_ARM_REG_C1_C0_2) | (0xf << 20))
        u.reg_write(UC_ARM_REG_FPEXC, 1 << 30)
        super().__init__(u, scenario)
        self.delays = []
        self.entry = struct.unpack_from('<I',arm_image,24)[0]
        phoff, = struct.unpack_from('<I',arm_image,28)
        size, count = struct.unpack_from('<HH',arm_image,42)
        pages = set()
        for i in range(count):
            kind, off, va, _, length, memsz, _, _ = struct.unpack_from('<8I',arm_image,phoff+i*size)
            if kind != 1 or not memsz:
                continue
            for page in range(va & ~4095, (va+memsz+4095) & ~4095, 4096):
                if page not in pages:
                    u.mem_map(page,4096); pages.add(page)
            u.mem_write(va,arm_image[off:off+length])
        u.mem_map(DELAY,4096); u.mem_write(DELAY,bytes.fromhex('1eff2fe1'))  # bx lr
        from unicorn import UC_HOOK_CODE
        u.hook_add(UC_HOOK_CODE,self.delay,begin=DELAY,end=DELAY+3)
        u.mem_map(RESULT,0x10000)

    def delay(self,u,addr,size,_):
        self.delays.append(u.reg_read(UC_ARM_REG_R0))

    def execute(self):
        u = self.uc
        for reg, val in [(UC_ARM_REG_SP,RESULT+0xf000),(UC_ARM_REG_LR,STOP),(UC_ARM_REG_R0,DELAY),(UC_ARM_REG_R1,RESULT)]: u.reg_write(reg,val)
        u.emu_start(self.entry,STOP,count=3000000)
        assert u.reg_read(UC_ARM_REG_PC) == STOP
        r = Result.from_buffer_copy(u.mem_read(RESULT,ctypes.sizeof(Result)))
        return u.reg_read(UC_ARM_REG_R0),r


def firmware(tmp):
    llvm = ROOT/'desktop/.build/tools/usr'
    env = dict(os.environ,LD_LIBRARY_PATH=os.pathsep.join(str(llvm/p) for p in ('lib/x86_64-linux-gnu','lib/llvm-18/lib')))
    elf = tmp/'fw.elf'
    subprocess.run([llvm/'bin/ld.lld-18','-Ttext=0x100000','--no-undefined','-e','mocha_wifi_probe',OUT/'mocha_wifi.o',OUT/'probe.o','-o',elf],check=True,env=env)
    image = elf.read_bytes()
    report = {}
    for name, expected in [('active',0),('quiet',0),('no_card',10),('bad_cis',12),('r5',13),('mismatch',15),('dpd_stuck',2)]:
        model = CardModel(image,name)
        status,r = model.execute()
        assert status == r.probe_status == expected, (name,status,r.probe_status,r.step,r.last_command)
        assert model.mmio[PMC+0x1c8] == 7 and model.mmio[PMC+0x20] == 0
        if name == 'dpd_stuck': assert not model.powers and r.restore_status == 2
        else:
            assert r.restore_status == 0 and model.powers == [0,1,0,1] and model.delays.count(100000) == 4
            assert model.mmio[GPIO+0x52c] == 0xc3 and model.mmio[GPIO+0x600] == 0x0f and model.mmio[GPIO+0x604] == 0xf0
            assert model.mmio[SD+0x38] == model.mmio[SD+0x34] == model.mmio[SD+0x30] == 0
        if not status:
            assert r.step == 6 and r.functions == 2 and r.ocr == 0xa0ff8000
            assert (r.manufacturer,r.product,r.fn1_manufacturer,r.fn1_product,r.fn2_manufacturer) == (0x2d0,0xbeef,0x2d0,0xface,0)
            assert r.cmd52_value == r.cmd53_value == 0x80 and model.fifo_read == 1
            assert (r.irq_pending,r.dat1_irq_seen,r.wow_seen_high,r.irq_enable) == ((2,1,1,3) if name=='active' else (0,0,0,3))
        report[name] = dict(status=status,step=r.step,restore=r.restore_status,commands=dict(model.commands),sdhci_card_irq=r.dat1_irq_seen,cccr_intx=r.irq_pending,pu5=r.wow_seen_high)
    return report


class WinHost(sd.ArmHost):
    def __init__(self,path,r4=0x20ff8000,timeout=False):
        super().__init__(path)
        self.r4 = r4
        self.timeout = timeout

    def external(self,uc,addr,size,data):
        name = self.stubs[addr]
        a,b,c = (uc.reg_read(x) for x in sd.ARG_REGS[:3])
        super().external(uc,addr,size,data)
        if name=='SdPortWriteRegisterUlong' and (a,b,c)==(sd.HOST,12,0x05020000) and self.reg(8,4)==0 and not self.timeout:
            self.reg(0x30,4,1)
            self.reg(0x10,4,self.r4)


def windows(tmp):
    # The original model names its input mochasd3.sys. Both links point to our output.
    (tmp/'mochasd3.sys').symlink_to(OUT/'mochawifi.sys')
    (tmp/'build.json').symlink_to(OUT/'build.json')
    h = WinHost(tmp)
    slot, scratch, req, buf = sd.SLOT, sd.SCRATCH, sd.REQUEST, sd.BUFFER
    assert h.call('DriverEntry',0x11,0x22)==0
    regs=struct.unpack_from('<18I',h.registration)
    assert regs[0]==0x4c and all(regs[1:17]) and (regs[3]&~1)==h.base+h.manifest['symbols']['MochaInterrupt']
    assert h.init(0x700b0400)==sd.BAD_CONFIG
    h.pending_acpi = True
    assert h.init(0x700b0000)==0 and h.queries==['MCKH']
    assert h.call('MochaGetCardDetectState',slot)==1
    h.call('MochaGetSlotCapabilities',slot,scratch)
    assert h.get(scratch+28)==(1<<4|1<<16|1<<24|1<<25)
    assert h.bus(4,1)==h.bus(4,2)==0 and h.reg(0x29,1)==0x0b and h.bus(4,3)==sd.UNSUPPORTED
    for freq, div in [(400,120),(25000,2)]:
        assert h.bus(3,freq)==0 and h.reg(0x2c,2)>>8==div//2
    assert h.bus(6,4)==0 and h.reg(0x28,1)&2 and h.bus(6,1)==0
    assert h.bus(12,1)==0 and h.reg(0x2a,1)&8 and h.bus(12,0)==0 and not h.reg(0x2a,1)&8
    single = WinHost(tmp,r4=0x20000080)
    assert single.init(0x700b0000)==0 and single.bus(4,3)==0 and single.bus(4,1)==sd.UNSUPPORTED
    absent = WinHost(tmp,timeout=True)
    assert absent.init(0x700b0000)==sd.TIMEOUT and absent.call('MochaGetCardDetectState',slot)==0
    for idx,response,raw,flags in [(5,6,0xa0ff8000,2),(52,7,0x81,0x1a)]:
        h.request(idx,response=response); h.put(req+36,0x200000)
        assert h.issue()==sd.PENDING and h.writes[-1]==(12,4,(idx<<24)|(flags<<16))
        h.reg(0x10,4,raw); h.dpc(1); h.finish_one(0)
        h.call('MochaGetResponse',slot,req+8,scratch)
        assert h.get(scratch)==raw
    # Actual CMD53 byte reads and writes, unaligned seven-byte buffer and guard bytes.
    for direction,ready in [(1,0x20),(2,0x10)]:
        h.request(53,direction=direction,size=7,response=7)
        arg = (0x80000000 if direction==2 else 0) | (1<<28) | (1<<26) | (0x1000a<<9) | 7
        h.put(req+36,arg); h.reg(0x10,4,0)
        assert h.issue()==sd.PENDING and h.writes[-1]==(12,4,0x353a0000 | (16 if direction==1 else 0))
        h.dpc(ready|1); h.finish_one(0)
        packet=bytes.fromhex('01020304050607'); h.uc.mem_write(buf-1,b'\xff'+packet+b'\xee'); h.fifo_out.clear()
        if direction==1:
            h.fifo_in.extend([0x04030201,0xaa070605]); h.uc.mem_write(buf,bytes(7))
        h.put(req,3); assert h.issue()==sd.PENDING; h.dpc(2); h.finish_one(0,2)
        assert bytes(h.uc.mem_read(buf-1,9))==b'\xff'+packet+b'\xee'
        if direction==2: assert h.fifo_out==[0x04030201,0x00070605]
    for direction,ready in [(1,0x20),(2,0x10)]:
        h.request(53,direction=direction,blocks=2,size=512,response=7,auto12=1)
        arg = (0x80000000 if direction==2 else 0) | (2<<28) | (1<<27) | 2
        h.put(req+36,arg); h.reg(0x10,4,0)
        assert h.issue()==sd.PENDING and h.writes[-1]==(12,4,0x353a0022 | (16 if direction==1 else 0))
        if direction==1: h.fifo_in.extend([0x12345678]*256)
        h.fifo_out.clear(); h.dpc(1|ready|2); h.finish_one(0); h.put(req,3)
        assert h.issue()==sd.PENDING; h.dpc(ready); h.finish_one(sd.MORE,2)
        assert h.issue()==sd.PENDING; h.finish_one(0,3); h.dpc(2); h.finish_one(0,3)
        if direction==1: assert bytes(h.uc.mem_read(buf,1024))==bytes.fromhex('78563412')*256
        else: assert len(h.fifo_out)==256
    for idx in (52,53):
        h.request(idx,direction=int(idx==53),size=1,response=7); assert h.issue()==sd.PENDING
        h.reg(0x10,4,0x800); h.dpc(1|0x20); h.finish_one(sd.IO_ERROR)
    h.call('MochaToggleEvents',slot,0x8101,1)
    assert h.reg(0x34,4)==h.reg(0x38,4) and h.reg(0x38,4)&0x100
    assert h.interrupt(0x100)==(1,0,0,0) and h.get(scratch+9,1)==1
    assert h.interrupt(0x101)==(1,1,0,0) and h.get(scratch+9,1)==1 and h.reg(0x30,4)==0
    assert h.interrupt(0)==(0,0,0,0) and h.get(scratch+9,1)==0
    counters=h.base+h.manifest['symbols']['MochaWifiCounters']
    values=struct.unpack('<8I',bytes(h.uc.mem_read(counters,32)))
    assert values[:4]==(2,2,5,2) and values[4:6]==(0xa0ff8000,0x800),values
    return {'pe_sha256':h.manifest['sha256'],'callbacks':16,'CMD5':values[0],'CMD52':values[1],'CMD53':values[2],'SDHCI_DAT1':values[3],
            'cases':['R4 high/low VDD windows and absence','R4/R5 preservation and error propagation','byte read/write and 2x512 block read/write',
                     'no automatic CMD12 on SDIO; coalesced and early transfer completion','DAT1-only, concurrent completion, and spurious IRQ']}


def aml(tmp):
    """Run the published methods against ACPICA simulated SystemMemory regions."""
    import re
    tools = ROOT / '.deps/acpica/usr/bin'
    fixture = r'''DefinitionBlock ("", "SSDT", 2, "MOCHA", "WIFITEST", 1) {
        External (_SB.SDC1.SCLK, FieldUnitObj) External (_SB.SDC1.MCKH, MethodObj)
        External (_SB.SDC1.WOWI, FieldUnitObj) External (_SB.SDC1.WFN1.MWOW, MethodObj)
        External (_SB.SDC1.PXWR, FieldUnitObj) External (_SB.SDC1.WLEN, FieldUnitObj)
        External (_SB.SDC1._PS0, MethodObj) External (_SB.SDC1._PS3, MethodObj)
        Method (TCLK, 1) { \_SB.SDC1.SCLK = Arg0 Return (\_SB.SDC1.MCKH ()) }
        Method (TIRQ, 1) { \_SB.SDC1.WOWI = Arg0 Return (\_SB.SDC1.WFN1.MWOW ()) }
        Method (TPWR, 2) {
            \_SB.SDC1.WLEN = Arg0
            \_SB.SDC1.PXWR = Zero
            If (Arg1) { \_SB.SDC1._PS0 () } Else { \_SB.SDC1._PS3 () }
            Return (\_SB.SDC1.PXWR)
        }
    }'''
    (tmp/'test.asl').write_text(fixture)
    subprocess.run([tools/'iasl','-we','-p',tmp/'test',tmp/'test.asl'],check=True,capture_output=True)
    cases = {'TCLK 0':408000000, 'TCLK 15':48000000, 'TCLK 0x20000000':0,
             'TIRQ 0':0, 'TIRQ 1':1, 'TPWR 0 1':0x8080, 'TPWR 1 0':0x8000,
             'TPWR 1 1':0, 'TPWR 0 0':0}
    command = ';'.join('evaluate '+case for case in cases)
    result = subprocess.run([tools/'acpiexec','-b',command,OUT/'SDC1.aml',tmp/'test.aml'],
                            check=True,capture_output=True,text=True)
    values = [int(v,16) for v in re.findall(r'\[Integer\] = ([0-9A-Fa-f]+)',result.stdout)]
    assert values == list(cases.values()), result.stdout[-3500:]
    return cases


def target_completions(tmp):
    """Run 15035's real completion, DPC and Type 3 redispatch on an SDIO request."""
    import hashlib
    import pefile
    from unicorn import UC_HOOK_CODE
    raw = (ROOT/'build/win15035-idle-check.3nBYD9X5/sdport.sys').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == sd.PORT_SHA
    port = pefile.PE(data=raw)
    mini = pefile.PE(str(OUT/'mochawifi.sys'))
    complete_iat = next(i.address for d in mini.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name==b'SdPortCompleteRequest')
    complete_rva = next(i.address for i in port.DIRECTORY_ENTRY_EXPORT.symbols if i.name==b'SdPortCompleteRequest')
    imports = {i.name.decode():i.address for d in port.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name}
    base = port.OPTIONAL_HEADER.ImageBase
    host, table, log, slot = (sd.MEM+n for n in (0x8000,0x8400,0x8600,0xa000))
    cases = {}
    for name, expected in [('cmd53_read',sd.OK),('cmd53_r5_error',sd.IO_ERROR)]:
        h = WinHost(tmp)
        assert h.init(0x700b0000) == sd.OK
        u = h.uc
        u.mem_map(base,port.OPTIONAL_HEADER.SizeOfImage)
        u.mem_write(base,port.get_memory_mapped_image())
        h.put(complete_iat,(base+complete_rva)|1)
        h.put(slot+8,host); h.put(host+8,host+0x180)
        h.put(host+0x9c,table); h.put(host+0xbc,sd.SLOT-8)
        h.put(table+0x10,(h.base+h.manifest['symbols']['MochaIssueRequest'])|1)
        h.put(slot+0xcfc,3); h.put(slot+0xd00,log)
        queued, lock, redispatch, terminal = [], [], [], []

        def kernel(uc, address, width, service):
            a,b,c,_ = (uc.reg_read(r) for r in sd.ARG_REGS)
            value = 0
            if service=='KeInsertQueueDpc':
                assert (a,b,c)==(slot+0xb6c,sd.REQUEST,0) and not queued and h.lock is None
                queued.append(b)
                value=1
            elif service=='KeSetTimer':
                assert a==sd.REQUEST+0xa8
            elif service=='KeAcquireInStackQueuedSpinLock':
                assert a==sd.REQUEST+0xf8 and not lock
                lock.append((b,h.irql))
                h.irql=2
            elif service=='KeReleaseInStackQueuedSpinLock':
                handle,h.irql=lock.pop()
                assert a==handle
            else:
                h.put(a,0,8)
                uc.reg_write(UC_ARM_REG_R1,0)
            uc.reg_write(UC_ARM_REG_R0,value)

        names = ('KeSetTimer','KeAcquireInStackQueuedSpinLock','KeReleaseInStackQueuedSpinLock',
                 'KeInsertQueueDpc','KeQueryInterruptTimePrecise')
        for i, service in enumerate(names):
            stub=sd.STUB+0xf40+4*i
            h.put(imports[service],stub|1)
            u.mem_write(stub,bytes.fromhex('7047'))
            u.hook_add(UC_HOOK_CODE,kernel,user_data=service,begin=stub,end=stub)

        def boundary(uc, address, width, unused):
            if address==base+0x2b10:
                redispatch.append(uc.reg_read(UC_ARM_REG_R0))
                return
            request=uc.reg_read(UC_ARM_REG_R0)
            if address==base+0xa9dc:
                assert h.get(slot+0x1d38)==expected and uc.reg_read(sd.ARG_REGS[2])==base+0x9e11
                request=h.get(uc.reg_read(UC_ARM_REG_SP))
            assert request==sd.REQUEST
            terminal.append(h.get(request+0x54))
            uc.reg_write(UC_ARM_REG_PC,uc.reg_read(UC_ARM_REG_LR))

        for rva in (0x2b10,0x2dac,0xa9dc):
            u.hook_add(UC_HOOK_CODE,boundary,begin=base+rva,end=base+rva)

        def run_dpc():
            assert queued==[sd.REQUEST]
            for reg,value in zip(sd.ARG_REGS,(slot+0xb6c,slot,queued.pop(),0)):
                u.reg_write(reg,value)
            u.reg_write(UC_ARM_REG_SP,sd.STACK+0xb000)
            u.reg_write(UC_ARM_REG_LR,sd.STOP|1)
            h.irql=2
            u.emu_start((base+0x2a78)|1,sd.STOP,count=200000)
            assert u.reg_read(UC_ARM_REG_PC)==sd.STOP and not lock
            h.irql=0

        h.request(53,direction=1,size=7,response=7)
        h.put(sd.REQUEST+36,(1<<28)|(1<<26)|(0x1000a<<9)|7)
        h.put(sd.REQUEST+0x94,slot)
        assert h.issue()==sd.PENDING
        h.reg(0x10,4,0x0800 if expected else 0)
        h.fifo_in.extend([0x04030201,0x88070605])
        h.dpc(1|0x20|2)
        run_dpc()
        if expected==sd.OK:
            assert h.get(sd.REQUEST)==3 and redispatch==[sd.PENDING]
            run_dpc()
            assert bytes(u.mem_read(sd.BUFFER,7))==bytes(range(1,8)) and not h.fifo_in
        else:
            assert not redispatch and len(h.fifo_in)==2
        assert terminal==[expected] and not queued
        cases[name]={'redispatches':len(redispatch),'terminal_ntstatus':expected}
    return {'sdport_sha256':sd.PORT_SHA,'cases':cases,
            'modeled':'kernel locks, timer, clock, DPC queue and terminal worker/finalizer'}


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir=OUT) as temp:
        tmp=Path(temp)
        report={'evidence':'MODEL, synthetic CIS and interrupt inputs','firmware':firmware(tmp),'windows':windows(tmp),
                'aml':aml(tmp),'inbox_completion':target_completions(tmp)}
    (OUT/'model.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
