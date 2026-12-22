#!/usr/bin/env python3
"""Check the 15035 SDPORT callback ABI and execute its actual storage-ID formatter to its call boundary."""
import argparse
import json
import re
import struct
import uuid
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_MEM, ARM_REG_PC
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP

from build import OUT, PORT_SHA, digest, require, target_file, write_file

STOR_SYS_SHA = '38e893937da97c09ba9a0641dcc1a2162207f85a88035138172b7afb1a05a420'
STOR_INF_SHA = 'c1aac6f7a47392e88f698633de17dde701e99aa0bcf721f36ab631574ad1f965'


def storage_arguments(pe):
    base = pe.OPTIONAL_HEADER.ImageBase
    heap, stack, allocator = 0x300000, 0x400000, 0x500000
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    uc.mem_map(base,pe.OPTIONAL_HEADER.SizeOfImage)
    uc.mem_write(base,pe.get_memory_mapped_image())
    for location in [heap,stack,allocator]:
        uc.mem_map(location,0x1000)
    entry = next(i for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name == b'ExAllocatePoolWithTag')
    uc.mem_write(entry.address,struct.pack('<I',allocator|1)); uc.mem_write(allocator,bytes.fromhex('7047'))
    def allocate(machine, address, size, _):
        require(machine.reg_read(UC_ARM_REG_R1)==0x80,'unexpected ID allocation')
        machine.reg_write(UC_ARM_REG_R0,heap+0x300)
    uc.hook_add(UC_HOOK_CODE,allocate,begin=allocator,end=allocator)
    uc.mem_write(heap+0x98,struct.pack('<I',2))
    uc.reg_write(UC_ARM_REG_R0,heap); uc.reg_write(UC_ARM_REG_R1,heap+0x200)
    uc.reg_write(UC_ARM_REG_SP,stack+0xf00); uc.reg_write(UC_ARM_REG_LR,allocator+0x201)
    uc.emu_start((base+0x11580)|1,base+0x50a0,count=250)
    require(uc.reg_read(UC_ARM_REG_PC)==base+0x50a0 and uc.reg_read(UC_ARM_REG_R1)==0x80,'storage formatter not reached')
    args=[bytes(uc.mem_read(uc.reg_read(reg),32)).split(bytes(1),1)[0].decode('ascii') for reg in [UC_ARM_REG_R2,UC_ARM_REG_R3]]
    require(args==[r'%s\CLASS_STORAGE','SD'],'unexpected actual format and bus name')
    return args[0] % args[1]


def audit(out):
    port = target_file('System32/drivers/sdport.sys')
    store = target_file('System32/drivers/sdstor.sys')
    inf = target_file('INF/sdstor.inf')
    for raw,sha in [(port,PORT_SHA),(store,STOR_SYS_SHA),(inf,STOR_INF_SHA)]:
        require(digest(raw)==sha,'unexpected original Windows input')
    pe=pefile.PE(data=port); base=pe.OPTIONAL_HEADER.ImageBase
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB); cs.detail=True
    def one(rva):
        return next(cs.disasm(pe.get_data(rva,4),rva,count=1))
    def mem32(rva):
        return struct.unpack('<I',pe.get_data(rva,4))[0]
    def literal(rva):
        ins=one(rva); m=ins.operands[1]
        require(m.type==ARM_OP_MEM and m.mem.base==ARM_REG_PC,f'no PC literal at {rva:x}')
        return mem32(((rva+4)&~3)+m.mem.disp)
    imports={s.address:s.name.decode() for m in pe.DIRECTORY_ENTRY_IMPORT for s in m.imports if s.name}
    evidence={}
    def instructions(group, expected):
        text={}
        for address, fragment in expected:
            ins=one(address); line=ins.mnemonic+' '+ins.op_str
            require(fragment in line,f'{address:x} expected {fragment}: {line}')
            text[f'0x{address:x}']=line
        evidence[group]=text
    instructions('registration_and_pio_layout',[(0xf70c,'#0x4c'),(0xfb94,'#0xab0'),(0xfb98,'#8]'),(0xfb9a,'blx'),
        (0x2866,'#0xac8]'),(0x2874,'#0xad4]'),(0x2878,'tst'),(0x2880,'#0xad4]'),(0x2884,'#2')])
    instructions('card_detect_callbacks',[(0x45e4,'#0x34]'),(0x45e8,'blx'),(0x76a0,'#0x34]'),(0x76a2,'blx'),(0x10148,'#0x34]'),(0x1014a,'blx')])
    # Three callback-containing functions are materialized as queued work, with an alternate system-thread queue.
    for rva,func in [(0x46e8,0x4550),(0x4428,0x768c),(0x51ac,0xf9b0)]:
        require((literal(rva)-base)&~1 == func,'unexpected worker')
    instructions('card_detect_work_dispatch',[(0x46ee,'#0xaaa8'),(0x442e,'#0xa9dc'),(0x51b6,'#0xa9dc'),
        (0xaa68,'#0xaaa8'),(0xa876,'blx r5'),(0xa8ce,'blx r5'),(0xaaa8,'#0xb164'),(0xaaac,'#1'),(0xaab0,'pc, [ip]')])
    expected_imports={0xa912:'PsCreateSystemThread',0xa970:'PsCreateSystemThread',0xa83c:'KeRemoveQueue',0xa894:'KeRemoveQueue',
                      0xaa4a:'KeInsertQueue',0x2c7a:'KeAcquireInStackQueuedSpinLock',0x2c92:'KeReleaseInStackQueuedSpinLock',
                      0x1b42:'KeInsertQueueDpc',0xfc64:'KeInitializeDpc',0x2cae:'KeWaitForSingleObject',
                      0x2cc2:'KeClearEvent',0x4316:'KeAcquireInStackQueuedSpinLockAtDpcLevel',
                      0x4380:'KeReleaseInStackQueuedSpinLockFromDpcLevel'}
    for addr,name in expected_imports.items():
        require(imports[literal(addr)]==name,f'{addr:x} wrong import')
    require(imports[base+0xb164]=='IoQueueWorkItemEx','work item thunk')
    evidence['worker_and_completion_imports']={f'0x{r:x}':s for r,s in expected_imports.items()}
    evidence['worker_and_completion_imports']['0xb164']='IoQueueWorkItemEx'
    instructions('issue_and_complete',[(0x2c6a,'#0x10]'),(0x2c74,'blx'),(0x2c86,'#0x10]'),(0x2c90,'blx'),
        (0x2c94,'mov r4, r0'),(0x2c9a,'blx'),(0x2cd2,'mov r0, r4'),(0x1b3a,'#0x54]'),(0x1b48,'blx')])
    require((literal(0xfc68)-base)&~1 == 0x2a78,'unexpected completion DPC')
    instructions('completion_reentry_and_sync_wait',[(0xfc70,'#0xb6c'),(0xfc74,'blx'),(0x1b3e,'#0xb6c'),
        (0x2a82,'#0x54]'),(0x2a8e,'#0x2ad6'),(0x2ad8,'#0x2d0c'),(0x2afe,'#3'),(0x2b04,'str r3, [r5]'),
        (0x2b0a,'mov r1, r5'),(0x2b0c,'#0x2b18'),(0x2b10,'b #0x2adc'),(0x2c9e,'#3'),(0x2ca0,'#0x2cd2'),
        (0x2ca2,'#0x74]'),(0x2cba,'#0x98'),(0x2cc0,'blx'),(0x2ccc,'#0x54]')])
    instructions('request_dpc_lock',[(0x431c,'#0x28'),(0x4320,'#0xf8'),(0x4324,'blx'),(0x4376,'#0x18]'),
        (0x437e,'blx'),(0x4382,'#0x28'),(0x4386,'blx')])
    hid=storage_arguments(pe); text=inf.decode('utf-16')
    section=re.search(r'(?im)^\[Generic\.NTarm\]\s*\n([^\[]+)',text)[1]
    require(hid in section and 'AddService=sdstor' in text and 'BootFlags,0x00010003,0x00000008' in text,'SD storage INF mismatch')
    guid=uuid.UUID('6bb24d81-e924-4825-af49-3acd33c1d820')
    require(pe.get_data(0xb300,16)==guid.bytes_le and all(mem32(x)==base+0xb300 for x in [0x5b68,0x107d4]),'SD bus interface mismatch')
    report={'sdport_sha256':PORT_SHA,'sdstor_sys_sha256':STOR_SYS_SHA,'sdstor_inf_sha256':STOR_INF_SHA,
            'child_id_from_ARM_format_arguments':hid,'class_branch':2,'child_model':'[Generic.NTarm] sdstor_Install',
            'sdport_sd_interface_guid':str(guid),'work_item':'IoQueueWorkItemEx','evidence_rva':evidence,
            'scope':'Original port instructions, modeled allocator and input extension, INF matching. Live PnP, interface exchange, volume mount and code-signing trust require further evidence.'}
    write_file(out/'target-15035.json',(json.dumps(report,indent=2)+'\n').encode())
    print(hid, '[Generic.NTarm] sdstor_Install; verified 15035 callbacks, PIO layout, work-item dispatch and completion')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--output',type=Path,default=OUT)
    audit(parser.parse_args().output.resolve())
