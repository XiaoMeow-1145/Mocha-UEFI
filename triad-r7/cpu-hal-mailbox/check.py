#!/usr/bin/python3
"""Pair the 15035 HAL mailbox writer with the R7 resident in isolated ARM contexts."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone
import pefile
import unicorn as uc
from unicorn import arm_const as arm

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT/'windows-desktop/touch-pe'), str(HERE.parent/'cpu-handoff')]
import media
import resident_tests as rt
import landing

OUT = ROOT/'build/windows-triad-r7'
WIM, FW = OUT/'media/pe1/boot.wim', OUT/'cpu-handoff'
WIM_SHA = '51d4b423ac29b2a128248dee001813e587df6607d237d3339d335934d679e561'
HAL_SHA = '0fc1a42f95f632c7e9c03a662945bdfcdce02adf7135ebdcf42c4280321dacbc'
NT_SHA = '4d543dcdce34d2dbc110e7d9e3c579d19574b2c68bdc75a205df3c9e0f8756d1'
RES_SHA = '5baedc5ef1cb9936978b4d3bd18ca07e52c12d1a34ec0325af8b3999fca42f95'
MAP_SHA = 'a64664cf53a3f35651391bee7fdea58c07e8d24d7815920ae39c1bc2dabdf266'
BASE, TABLE, CONTEXT, STACK, RET = 0x80010000, 0x42000000, 0x43000000, 0x44000000, 0x45000000
KVA = 0x85001000  # Synthetic kernel VA; not the AP's mailbox physical address.
BLOB = bytes((13*i+7) % 256 for i in range(0x3a0))
need = media.require


def inputs():
    need(media.sha(WIM) == WIM_SHA, 'Wrong field boot WIM')
    hal, nt = [media.wim_file(WIM, 'Windows/System32/'+n) for n in ('hal.dll', 'ntoskrnl.exe')]
    need((media.digest(hal), media.digest(nt)) == (HAL_SHA, NT_SHA), 'Wrong HAL/kernel pair')
    with pefile.PE(data=nt) as n:
        need(any(d.dll.lower() == b'hal.dll' and any(s.name == b'HalStartNextProcessor' for s in d.imports)
                 for d in n.DIRECTORY_ENTRY_IMPORT), 'Missing kernel import')
    with pefile.PE(data=hal) as h:
        need(h.FILE_HEADER.Machine == 0x1c4 and h.OPTIONAL_HEADER.ImageBase == BASE and
             h.VS_FIXEDFILEINFO[0].FileVersionLS == 15035 << 16, 'Wrong ARM HAL')
        need(any(s.name == b'HalStartNextProcessor' and s.address == 0xb621 and not s.forwarder
                 for s in h.DIRECTORY_ENTRY_EXPORT.symbols), 'Wrong startup export')
        imports = {s.address: s.name for d in h.DIRECTORY_ENTRY_IMPORT for s in d.imports}
        need(imports.get(BASE+0x2b07c) == b'MmGetPhysicalAddress' and
             imports.get(BASE+0x2b28c) == b'KeInvalidateRangeAllCaches', 'Wrong startup imports')
        image = h.get_memory_mapped_image()
        need(struct.unpack_from('<9I', image, 0xdb98) == tuple(BASE+r for r in
             (0x2b28c,0x262f8,0x2af1,0x2bcf,0x2af5,0x2af9,0x2b07c,0x2c29,0x2aed)),
             'Wrong template or preparation operands')
        dis = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
        for pos, target in [(0xb650,0x3153c),(0x315b6,0x5208),(0x315c2,0xc870),(0x315d6,0xc82c),(0x5238,0x2ce0)]:
            i = next(dis.disasm(image[pos:pos+4],pos))
            need(i.mnemonic=='bl' and int(i.op_str.lstrip('#'),0)==target, 'Unexpected startup call')
        need(struct.unpack_from('<IIII',image,0x5264)==(0xc000000d,0x800362f8,0x800365b0,0x800365c4), 'Wrong writer globals')
        i = next(dis.disasm(image[0x5250:0x5254],0x5250))
        need((i.mnemonic,i.op_str)==('dsb','sy'), 'Missing publication barrier')
    need(media.sha(FW/'resident.bin')==RES_SHA and media.sha(FW/'resident.nm')==MAP_SHA, 'Wrong resident')
    syms = {s:int(a,16) for a,_,s in (l.split() for l in (FW/'resident.nm').read_text().splitlines())}
    return image,(FW/'resident.bin').read_bytes(),syms


def publish(image, page, physical, index, count, ident, jump, blob=BLOB):
    need(len(blob) == 0x3a0, 'Wrong startup context size')
    u = uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    u.mem_map(BASE,(len(image)+4095)&~4095); u.mem_write(BASE,image)
    for addr in (TABLE, CONTEXT, STACK, RET, KVA):
        u.mem_map(addr,4096)
    u.mem_write(CONTEXT,blob); u.mem_write(KVA,page)
    u.mem_write(BASE+0x265c4,rt.pack(count)); u.mem_write(BASE+0x265b0,rt.pack(TABLE))
    u.mem_write(BASE+0x262f8,struct.pack('<Q',jump))
    row = TABLE+0x38*index
    u.mem_write(row,rt.pack(ident)); u.mem_write(row+0x18,struct.pack('<Q',physical)); u.mem_write(row+0x20,rt.pack(KVA))
    u.reg_write(arm.UC_ARM_REG_CPSR,0x1d3); u.reg_write(arm.UC_ARM_REG_FPEXC,1<<30)
    u.reg_write(rt.REG[0],index); u.reg_write(rt.REG[1],CONTEXT)
    u.reg_write(arm.UC_ARM_REG_SP,STACK+0xff0); u.reg_write(arm.UC_ARM_REG_LR,RET|1)
    events, copied, writes = [], set(), []
    def store(_u,_ac,addr,n,_v,_):
        if STACK <= addr and addr+n <= STACK+4096:
            return
        # The linked copy initializes one private dispatch byte on a cold A15.
        if addr == BASE+0x254fc:
            need((_u.reg_read(arm.UC_ARM_REG_PC), n, _v) == (BASE+0x3068, 1, 2) and
                 bytes(_u.mem_read(addr, 1)) == b'\0' and events == ['linked_copy'],
                 'Unexpected copy-selector write')
            events.append('copy_selector_init_2')
            return
        need(KVA <= addr and addr+n <= KVA+0x800, f'Unexpected HAL write at {addr:#x} ({n} bytes)')
        off = addr-KVA; writes.append((off,n))
        if off >= 0x18:
            copied.update(range(off,off+n))
        else:
            events.append([off,n])
    def code(_u,pc,_n,_):
        if pc == BASE+0x2ce0: events.append('linked_copy')
        if pc == BASE+0x5250: events.append('dsb_sy')
    u.hook_add(uc.UC_HOOK_MEM_WRITE,store); u.hook_add(uc.UC_HOOK_CODE,code)
    u.emu_start(BASE+0x5209,RET,count=20000)
    need(u.reg_read(arm.UC_ARM_REG_PC)==RET,'HAL did not return')
    result = bytes(u.mem_read(KVA,4096)); status = u.reg_read(rt.REG[0]); want = bytearray(page)
    if index >= count or physical == 0:
        need(status==0xc000000d and not events and not writes and result==page,'Unexpected write or status on rejected record')
    else:
        struct.pack_into('<I',want,0,ident); struct.pack_into('<Q',want,8,jump)
        struct.pack_into('<II',want,0x10,KVA+0x18,0xffffffff); want[0x18:0x3b8]=blob
        need(status==0 and result==want and copied==set(range(0x18,0x3b8)), 'Wrong context, fields, or guards')
        need(events[:2]==['linked_copy','copy_selector_init_2'] and events[-2:]==['dsb_sy',[0,4]] and writes[-1]==(0,4),'Wrong publication order')
    return result,status,events


def exercise():
    image,raw,syms = inputs(); outcomes = []
    for label,idx,iface,typ in [('ap1-arm',1,3,'arm'),('ap2-thumb',2,1,'thumb'),('ap3-arm',3,2,'arm'),
            ('different-interface',1,3,'id'),('high-jump-word',2,1,'wide'),('index-outside-count',1,3,'index'),('no-mailbox',3,2,'empty')]:
        a = rt.AP(raw,syms,idx,iface); a.enter()  # Synthetic CP15/GIC and qualifying wake, not AP release.
        old = bytes(a.m.mem_read(a.page,4096)); count = 1 if typ=='index' else 4
        ident = idx if typ=='id' else iface; jump = rt.OS+(0x101 if typ=='thumb' else 0)+(1<<32 if typ=='wide' else 0)
        page,st,events = publish(image,old,0 if typ=='empty' else a.page,idx,count,ident,jump)
        state = None
        if not st:
            a.m.mem_write(a.page,page[:0x800]); want = bytearray(a.m.mem_read(a.page,4096))
            need(want==page,'Bridge changed firmware-owned bytes')
            token = (5<<10)|7; state = a.wake(7,token)
            need(state==(typ if typ in ('arm','thumb') else 'wait'), 'Wrong resident decision: '+label)
            stores = [(rt.GICC+16,token)]
            if state!='wait':
                want[8:16]=bytes(8); want[0xf20:0xf24]=rt.pack(rt.GONE)
                stores.extend([(a.page+0xf20,rt.GONE),(a.page+8,0),(a.page+12,0)])
            need(bytes(a.m.mem_read(a.page,4096))==want and a.stores==stores,'Resident changed context or guards')
        outcomes.append(dict(case=label,index=idx,table_id=ident,expected_interface=iface,hal_status=hex(st),
                             hal_header_events=events,resident_outcome=state,page_sha256_after_hal=media.digest(page)))
    start,template = landing.prepare(image, BASE)
    entries = []
    for idx,iface in ((1,3),(2,1),(3,2)):
        a = rt.AP(raw,syms,idx,iface); a.enter()
        blob = bytes((13*i+7+idx)%256 for i in range(0x3a0))
        page,st,_ = publish(image,bytes(a.m.mem_read(a.page,4096)),a.page,idx,4,iface,start,blob)
        need(st==0, 'HAL rejected the normal landing')
        entry = landing.consume(a,page,blob,start,template,raw)
        entries.append(dict(affinity=idx,interface=iface,context_sha256=media.digest(blob),**entry))
    for key in ('page_pa_in_r0','context_sha256','first_context_word'):
        need(len({e[key] for e in entries})==3, 'Per-AP control did not differ: '+key)
    return dict(boot_wim=WIM_SHA,hal=HAL_SHA,nt=NT_SHA,resident=RES_SHA,cases=outcomes,physical_cpu_count=None,
                hal_template_bytes=landing.SIZE, hal_template_page_sha256=media.digest(template),
                windows_entry_first_reads=entries, windows_mmu_initialized=False,
                windows_booted=False,complete_hal_start_run=False,real_wake=False,media_modified=False)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--verify',action='store_true'); opt=p.parse_args()
    result=exercise()
    if opt.verify:
        need(result==json.loads((HERE/'receipt.json').read_text()),'Mailbox receipt differs')
        print('7 mailbox controls and 3 Windows first context reads matched; no board access.')
    else:
        print(json.dumps(result,indent=2,sort_keys=True))
