#!/usr/bin/env python3
"""Exercise the actual ARMNT dispatch through its PE entry, stopping at the first stage action."""
import argparse
import json
from pathlib import Path
import struct
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP,
                               UC_CPU_ARM_CORTEX_A15, UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC)
from media import require, sha


def dispatch(pe, command):
    base = pe.OPTIONAL_HEADER.ImageBase
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    vm.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A15)
    vm.reg_write(UC_ARM_REG_C1_C0_2, 0xf << 20)
    vm.reg_write(UC_ARM_REG_FPEXC, 1 << 30)
    vm.mem_map(base, (pe.OPTIONAL_HEADER.SizeOfImage+4095)&~4095)
    vm.mem_write(base,pe.get_memory_mapped_image())
    vm.mem_map(0x1000000,0x30000)
    cmd = 0x1001000
    vm.mem_write(cmd,(command+'\0').encode('utf-16le'))
    vm.reg_write(UC_ARM_REG_SP,0x102ff00)
    hooks = {}
    for dll in pe.DIRECTORY_ENTRY_IMPORT:
        for sym in dll.imports:
            addr = 0x1000000 + 4*len(hooks)
            hooks[addr] = sym.name.decode(); vm.mem_write(sym.address,struct.pack('<I',addr|1))
    result = []
    def string(ptr):
        raw = bytearray()
        for pos in range(0,1000,2):
            unit = vm.mem_read(ptr+pos,2)
            if unit == b'\0\0': return raw.decode('utf-16le')
            raw.extend(unit)
        raise ValueError('Unterminated UTF-16 command')
    def call(cpu, addr, size, unused):
        name = hooks[addr]; r0, r1 = (cpu.reg_read(n) for n in (UC_ARM_REG_R0,UC_ARM_REG_R1))
        if name == 'CreateProcessW': result.append(('spawn',string(r0),string(r1)))
        elif name == 'ExitProcess': result.append(('exit',r0))
        elif name == 'CM_Get_Device_ID_List_SizeW': result.append(('observe',))
        elif name == 'GetCommandLineW': r0 = cmd
        elif name == 'GetSystemTime': cpu.mem_write(r0,struct.pack('<8H',2017,3,1,1,12,0,0,0))
        elif name in ('GetStdHandle','WriteFile'): r0 = 1
        else: raise ValueError('unexpected dispatch import: '+name)
        if result: cpu.emu_stop(); return
        cpu.reg_write(UC_ARM_REG_R0,r0); cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
    vm.hook_add(UC_HOOK_CODE,call,begin=0x1000000,end=0x1000fff)
    vm.emu_start(base+pe.OPTIONAL_HEADER.AddressOfEntryPoint,0,count=120000)
    require(len(result)==1,'Dispatch did not reach a stage or exit')
    return result[0]


def check(exe):
    pe = pefile.PE(str(exe)); require(pe.FILE_HEADER.Machine==0x1c4,'Expected ARMNT helper')
    app, win = 'X:\\MochaTouch\\', 'X:\\Windows\\System32\\'
    stages = {'init':(win+'wpeinit.exe',''), 'root':(app+'certutil.exe',' -f -addstore Root '+app+'Driver\\Developer.cer'),
              'publisher':(app+'certutil.exe',' -f -addstore TrustedPublisher '+app+'Driver\\Developer.cer'),
              'driver':(win+'drvload.exe',' '+app+'Driver\\MochaTouchVhf.inf'), 'pnp':(app+'TouchStage.exe',' observe')}
    count = 0
    for mode in (*stages, 'observe'):
        if mode == 'observe': expected = ('observe',)
        else:
            child,args = stages[mode]; expected = ('spawn',child,child+args)
        for cmd in (app+'TouchStage.exe '+mode, '"'+app+'TouchStage.exe" '+mode+'  \t ',
                    '"X:\\path with space\\TouchStage.exe"\t"'+mode.upper()+'"\t '):
            actual = dispatch(pe,cmd); require(actual == expected, f'{cmd!r}: {actual}'); count += 1
    invalid = ('', '\t', 'foo', 'initX', 'init second','init ""','pnp\tinit','"pnp"extra','"init','observe second')
    for tail in invalid:
        cmd = app+'TouchStage.exe '+tail; require(dispatch(pe,cmd)==('exit',2),'Extra or invalid argument accepted: '+repr(tail))
    return dict(armnt_sha256=sha(exe), accepted_cases=count, rejected_cases=len(invalid),
                scope='linked ARMNT entry; modeled process, clock, console and Config Manager call boundaries')


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('exe',type=Path)
    print(json.dumps(check(ap.parse_args().exe),indent=2))
