#!/usr/bin/python3 -B
"""Offline CAR accesses in the menu-9 field MochaAud.sys, not a hardware test."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

sys.dont_write_bytecode = True
import capstone
import pefile
from unicorn import UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R6, UC_ARM_REG_R7

ROOT = Path(__file__).resolve().parents[2]
TRI = ROOT / 'triad-r7'
BOOT = 'triad-r7/2026-12-05-passive-cpu-mp-channel-boot.json'
R59 = 'triad-r7/gpu-i2c5-handoff/receipt.json'
MEDIA = 'windows-desktop/touch-pe/media.py'
HOST = 'audio-speaker/tests/pinned_arm.py'
PROFILE = 'audio-speaker/profiles.py'
COMP = 'build/windows-avwifi-15035-r6-delta/signed-replay/companions/'
MAP, LAYOUT = COMP+'MochaAud.map', COMP+'arm-layout.json'
IMAGE = 'build/windows-triad-r7/ram-passive-cpu-mp-channel-1/mocha-triad-passive-cpu-mp-channel-1.img'
MEMBER = 'MochaTriad/Drivers/Audio/MochaAud.sys'
IMAGE_SHA = '07d8a7bbfd6de3d1ec0172dac561866150d31f88289d7c2ffa73091859238f5b'
WIM_SHA = '7b0ca63fdc05a3a7f91bb403c755189a7085f9fd543aa84a05da69e5010241a9'
SYS_SHA = '69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d'
PINS = {BOOT:'a907a29fffe73e8282d6455de30af1d3d90e5b0e5b3f3b2c70e33ae21df4cc5d',
        R59:'7ff7e276c59a642156a3548996de1aa1dd51c68cd2fe55c7032429f87dbea49d',
        MEDIA:'ef30b9c824208b41121a5360088d66218ca0ba5e6d9bcc28bd3f612769f4d187',
        HOST:'e8a3fad3fda5b384611e277cc44e4403c065a6871e0827184a80c7d88cd65224',
        PROFILE:'a9d2a0bcb1573f3d73dcd4ff5effb02f7c0d513a94ccf57b3a7965df88b1c417',
        MAP:'ef0164fc182f95382217f6844c22687f183ddb8c97ac3d111e18409d9e565671',
        LAYOUT:'d794fe142938b14e77471f17ed49b3df1627613b6970375cbebb7ead0d5cec63'}
U32 = 0xffffffff
BUSY, CONFIG = 0x80000011, 0xc0000182
I2S, VAUDIO, VRST = 1 << 30, 0x01020c00, 0x01000c00
SOURCE, HUB = 0xe00000ff, 0xe01f00ff
# Site, mapped-slot displacement, bits used/selected, action. Saved masks refer
# to the eventual consumer; the actual load/store always transfers four bytes.
READS = {
    0x5172:(0x50,0xfc000000,'OSC selector[31:28], reference[27:26]'),
    0x51ce:(0x55c,0xc,'SPARE divider[3:2], extended mapping only'),
    0x5290:(0x14,4,'gate H'), 0x5298:(0x08,4,'reset H'),
    0x52b8:(0x360,0x800,'gate V'), 0x52c2:(0x358,0x800,'reset V'),
    0x52e4:(0x10,I2S,'gate L'), 0x52ec:(0x04,I2S,'reset L'),
    0x5554:(0x3ec,SOURCE,'save'), 0x5566:(0x3d0,HUB,'save'), 0x5574:(0x1d8,SOURCE,'save'),
    0x5582:(0x49c,1<<24,'save'), 0x5592:(0x4a0,31,'save'), 0x55c4:(0x10,I2S,'save masked'),
    0x55d4:(0x360,VAUDIO,'save masked'), 0x55e6:(0x04,I2S,'save masked'), 0x55f6:(0x358,VRST,'save masked')}
# Site, preceding read site (None for SET/CLR stores), offset, field mask,
# incoming field value: constant, saved context word, or oscillator-dependent.
WRITES = {
    0x3988:(0x3974,0x1d8,SOURCE,6<<29), 0x3ae0:(0x3ad0,0x4a0,31,1),
    0x3af8:(0x3aea,0x49c,1<<24,1<<24), 0x3b18:(0x3b02,0x1d8,SOURCE,2<<29),
    0x505c:(None,0x320,1<<12,1<<12), 0x506e:(None,0x304,1<<12,1<<12),
    0x50a6:(0x5094,0x124,0xe000ffff,4), 0x59e4:(None,0x300,1<<12,1<<12),
    0x534c:(0x533c,0x1d8,SOURCE,6<<29), 0x53c6:(None,0x300,I2S,'saved@130'),
    0x53d4:(None,0x430,VRST,'saved@134'), 0x53f0:(0x53e2,0x1d8,SOURCE,'saved@108'),
    0x5410:(0x53fc,0x49c,1<<24,'saved@10c'), 0x542c:(0x541e,0x4a0,31,'saved@110'),
    0x544e:(0x543a,0x3d0,HUB,'saved@104'), 0x546c:(0x545c,0x3ec,SOURCE,'saved@100'),
    0x54d8:(None,0x324,I2S,'~saved@128'), 0x54ec:(None,0x444,VAUDIO,'~saved@12c'),
    0x5680:(0x566c,0x3ec,SOURCE,'0x60000000 | (2 if 26MHz else 0)'),
    0x56bc:(0x56ac,0x3d0,HUB,'0xc0000000 | (2 if >13MHz else 0)'),
    0x56d6:(0x56c6,0x1d8,SOURCE,6<<29), 0x56e0:(None,0x320,I2S,I2S),
    0x56ec:(None,0x328,4,4), 0x56fa:(None,0x440,VAUDIO,VAUDIO),
    0x570a:(None,0x304,I2S,I2S), 0x5714:(None,0x30c,4,4), 0x5722:(None,0x434,VRST,VRST)}
READS.update({rd:(off,mask,'read-modify-write') for rd,off,mask,_ in WRITES.values() if rd is not None})
FUNCS = {0x38a0:'Quiesce',0x3ac4:'StartEngine',0x5014:'BusSetup',0x5168:'ClockM',
         0x527c:'MochaSocAvailable',0x5318:'MochaSocOff',0x550c:'MochaSocOn',0x57e4:'Transfer'}
CALLS = {0x32ce:0x2d54,0x34d6:0x51f4,0x5222:0x5014,0x34f0:0x527c,0x34fc:0x44c4,
         0x3508:0x550c,0x3514:0x4410,0x3520:0x3ac4,0x5280:0x5168,0x5512:0x5168,0x551a:0x527c,
         0x35a4:0x38a0,0x359a:0x38a0,0x39a6:0x5318,0x5256:0x57e4,0x59f2:0x5014}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def pin(path):
    p = ROOT/path
    need(p.is_file() and not p.is_symlink(), 'not a regular input: '+path)
    data = p.read_bytes()
    need(sha256(data).hexdigest() == PINS[path], 'changed input: '+path)
    return data


def field(work):
    b = json.loads(pin(BOOT))['host_image']; audit = json.loads(pin(R59))['binding']['field_board']
    img = ROOT/IMAGE
    media = runpy.run_path(str(ROOT/MEDIA))
    need((TRI/b['path']).resolve()==img and audit['image']==IMAGE and img.stat().st_size==b['bytes'] and
         media['sha'](img)==b['sha256']==audit['image_sha256']==IMAGE_SHA and audit['disk_offset']==972800,'field image')
    with TemporaryDirectory(dir=work, prefix='car-wim-') as d:
        wim = Path(d)/'field.wim'; volume = media['fat_volume'](img,audit['disk_offset'])
        media['copy_wim'](volume,wim); need(media['sha'](wim)==WIM_SHA,'nested WIM')
        index = media['wim_index'](wim); raw = media['wim_file'](wim,MEMBER)
    need((index['index'],index['architecture'],index['build'])==(1,'ARM','15035') and
         sha256(raw).hexdigest()==SYS_SHA and len(raw)==33264,'WIM index or signed member')
    return raw,audit,dict(image=IMAGE,image_sha256=IMAGE_SHA,partition_offset=int(volume.rsplit('@@',1)[1]),
                          wim='sources/boot.wim',wim_sha256=WIM_SHA,index=index,member=MEMBER,
                          member_bytes=len(raw),member_sha256=SYS_SHA)


class FixturePaths(dict):
    """The old harness takes a folder. Present WIM bytes in memory, not an unsigned substitute."""
    __truediv__ = dict.__getitem__


def acquire(host, paths, table, rows, phase_name):
    board,io,regs = host['BOARD'],host['IO'],host['R']

    class Probe(host['Machine']):
        def __init__(self):
            self.tagged = set(); self.events = []; self.domains = []; self.maps = []; self.stores = []
            self.bus_busy = self.wait_fail = False; self.phase = phase_name; self.hz = 19200000
            super().__init__(paths)
            for i in range(13): self.w32(board+4*i,0)
            self.set('carBytes',0)

        def kernel(self,u,pc,size,unused):
            if self.stubs[pc]=='MmMapIoSpace':
                lo,hi,n,cache = [u.reg_read(r) for r in regs]
                need(u.reg_read(UC_ARM_REG_LR)==host['BASE']+0x2e21 and (lo,hi,cache) in self.trans,'unexpected map import')
                i = self.trans[lo,hi,cache]; tag = io+i*4096
                need(i not in self.tagged,'duplicate map')
                self.maps.append((i,lo,n,tag)); self.tagged.add(i); u.reg_write(regs[0],tag)
            elif self.wait_fail and self.stubs[pc]=='KeWaitForSingleObject' and u.reg_read(regs[0])==0:
                u.reg_write(regs[0],0x102)
            else:
                super().kernel(u,pc,size,unused)

        def mmread(self,u,off,size,idx):
            need(idx in self.tagged,'read without map'); pc=u.reg_read(UC_ARM_REG_PC)-host['BASE']
            value = 0x100 if self.bus_busy and (idx,off)==(7,0x1c) else super().mmread(u,off,size,idx)
            if not idx:
                need(size==4 and READS.get(pc,(-1,))[0]==off,'unexpected CAR read '+hex(pc)+'+'+hex(off))
                self.events.append((pc,'R',off,value))
            elif pc in (0x52aa,0x52d6,0x52fe): self.domains.append(idx)
            return value

        def mmwrite(self,u,off,size,value,idx):
            need(idx in self.tagged,'write without map'); pc=u.reg_read(UC_ARM_REG_PC)-host['BASE']
            if not idx:
                need(size==4 and WRITES.get(pc,(0,-1))[1]==off,'unexpected CAR write '+hex(pc)+'+'+hex(off))
                rd,_,mask,v = WRITES[pc]
                if isinstance(v,int): want=v
                elif 'saved@' in v:
                    want=int.from_bytes(u.mem_read(board+int(v.split('@')[1],16),4),'little')
                    if v.startswith('~'): want=~want
                elif pc==0x5680: want=0x60000000 | (2 if self.hz==26000000 else 0)
                else: want=0xc0000000 | (2 if self.hz>13000000 else 0)
                want &= mask
                if rd is not None:
                    need(self.events and self.events[-1][:3]==(rd,'R',off),'RMW missing paired read '+hex(pc))
                    want |= self.events[-1][3] & ~mask
                need(value==want,f'CAR {pc:x} +{off:x}: write {value:x} != {want:x}')
                self.events.append((pc,'W',off,value))
            super().mmwrite(u,off,size,value,idx)

    m=Probe(); m.trans={}; raw,translated=[],[]
    # Use deliberately nonidentity translations, distinct again from the returned VAs.
    for i,base,raw_n,trans_n in rows:
        t=0x21000000+i*0x1000+(base-table[i][0]); m.trans[t,0,0]=i
        for lst,start,n in ((raw,base,raw_n),(translated,t,trans_n)):
            lst.append(struct.pack('<BBHQI',3,1,0,start,n))
    for k,lst in enumerate((raw,translated)):
        lst.insert(0,struct.pack('<BBHIII',2,1,0,5 if k else 136,136,1))
        m.u.mem_write(board+0x400+k*0x200,struct.pack('<IIIHHI',1,0,0,1,1,len(lst))+b''.join(lst))
    def slot_store(u,pc,size,unused):
        need(u.reg_read(UC_ARM_REG_R7)==board,'map store context')
        m.stores.append((u.reg_read(UC_ARM_REG_R6),u.reg_read(regs[0])))
    m.u.hook_add(UC_HOOK_CODE,slot_store,begin=host['BASE']+0x2e20,end=host['BASE']+0x2e20)
    status=m.call('MapResources',board,board+0x400,board+0x600)
    mapped=m.field('carBytes'); m.aperture=mapped
    need(m.stores==[(i,tag) for i,_,_,tag in m.maps] and not m.events,'mapping/array store mismatch')
    if status==0:
        need(len(m.maps)==13 and sorted(m.tagged)==list(range(13)) and
             struct.unpack('<13I',m.u.mem_read(board,52))==tuple(io+4096*i for i in range(13)) and
             all((n==mapped if i==0 else n==table[i][1]) for i,_,n,_ in m.maps),'unpaired map')
    return m,status


def replay(raw,audit,pe):
    profile=sys.modules.get('profiles')
    need(profile is None or Path(profile.__file__).resolve()==ROOT/PROFILE,'different fixture profiles already imported')
    h=runpy.run_path(str(ROOT/HOST)); base=h['BASE']; board=h['BOARD']
    need(base==pe.OPTIONAL_HEADER.ImageBase==0x400000 and
         (pe.FILE_HEADER.Machine,pe.OPTIONAL_HEADER.Magic,pe.OPTIONAL_HEADER.Subsystem)==(0x1c4,0x10b,1),'not signed ARMNT PE32 native')
    a=audit['field_namespace']['AUD0']; table=[tuple(int(x,16) for x in pair) for pair in a['fixed_rw_base_length']]
    need(a['hid']=='MOCH0002' and a['level_high_exclusive_gsi']==[136] and table[0]==(0x60006000,0x500) and
         len(table)==13 and pe.get_data(0x6610,104)==b''.join(struct.pack('<II',*t) for t in table),'field resource table')
    imp=[(d.dll.lower(),s.address-base) for d in pe.DIRECTORY_ENTRY_IMPORT for s in d.imports if s.name==b'MmMapIoSpace']
    need(imp==[(b'ntoskrnl.exe',0x6074)] and struct.unpack('<II',pe.get_data(0x2e68,8))==(base+0x6610,base+0x6074),'map IAT/table literal')
    paths=FixturePaths({'unsigned/MochaAud.sys':SimpleNamespace(read_bytes=lambda:raw),
                        'build.json':SimpleNamespace(read_text=lambda:json.dumps(dict(sys_sha256=SYS_SHA))),
                        'MochaAud.map':ROOT/MAP,'arm-layout.json':ROOT/LAYOUT})
    dis=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_THUMB)
    def ins(pc):
        s=pe.get_section_by_rva(pc); need(s and s.Characteristics & 0x20000000,'not executable')
        i=next(dis.disasm(pe.get_data(pc,4),pc,count=1)); return i
    def instruction(pc):
        i=ins(pc); return dict(rva=hex(pc),bytes=i.bytes.hex(),thumb=i.mnemonic+' '+i.op_str)
    for site,target in CALLS.items():
        i=ins(site); need((i.mnemonic,i.op_str)==('bl','#'+hex(target)),'different direct call '+hex(site))
    for pc,mn,operand in [(0x2dcc,'ldr','r3, [r1], #8'),(0x2e16,'ldrd','r0, r1, [r5, #4]'),
                          (0x2e1e,'blx','r4'),(0x2e20,'str.w','r0, [r7, r6, lsl #2]'),
                          (0x529a,'bic.w','r3, r2, r3'),(0x529e,'tst.w','r3, #4'),(0x56ea,'movs','r5, #4')]:
        i=ins(pc); need((i.mnemonic,i.op_str)==(mn,operand),'changed Thumb sequence '+hex(pc))
    for pc in READS.keys()|WRITES.keys():
        need(ins(pc).mnemonic.split('.')[0]==('ldr' if pc in READS else 'str'),'not a scalar word access '+hex(pc))
    mapping={}; phases={}; counts=Counter(); values=defaultdict(set); field_pcs=set(); alt_pcs=set()
    def make(name,rawlen=0x500,translen=0x500,split=False,reorder=False):
        rows=[(i,b,n,n) if i else (0,b,rawlen,translen) for i,(b,n) in enumerate(table)]
        if split: rows.insert(1,(0,table[0][0]+0x298,0x268,0x268))
        if reorder: rows.reverse()
        m,status=acquire(h,paths,table,rows,name); good=rawlen>=0x500 and translen>=0x500
        n=(0x560 if min(rawlen,translen)>=0x560 else 0x500) if good else 0
        need(status==(0 if good else CONFIG) and m.aperture==n,'length guard: '+name)
        if not good: need(not m.maps,'short first descriptor must reject before mapping')
        mapping[name]=dict(raw_length=hex(rawlen),translated_length=hex(translen),mapped_length=hex(n),
                           status=hex(status),map_store_count=len(m.stores),reversed=reorder,split=split)
        for rva,nm in {**FUNCS,0x2d54:'MapResources',0x32_40:'MochaBoardOpen',0x3474:'MochaBoardState'}.items():
            need(m.syms[nm]==base+rva,'wrong symbol companion '+nm)
        return m
    def run(m,label,fn,*args,want=None):
        m.events.clear(); m.domains.clear(); st=m.call(fn,board,*args)
        if want is not None: need(st==want,f'{label} status {st:x} != {want:x}')
        pcs={pc for pc,_,_,_ in m.events}; (field_pcs if m.aperture==0x500 else alt_pcs).update(pcs)
        for pc,_,_,v in m.events: counts[pc]+=1; values[pc].add(v)
        phases[label]=dict(entry=fn,status=hex(st),car_reads=sum(op=='R' for _,op,_,_ in m.events),
                           car_writes=sum(op=='W' for _,op,_,_ in m.events),car_pcs=[hex(pc) for pc in sorted(pcs)])
        return st
    for args in [('raw_short',0x4ff,0x560),('translated_short',0x560,0x4ff),
                 ('split_at_gpu',0x280,0x280,True),('raw_below_extended',0x55f,0x560),
                 ('translated_below_extended',0x560,0x55f),('cap_at_560',0x800,0x800)]: make(*args)
    field_m=make('field_reversed',reorder=True); ext=make('both_extended',0x560,0x560)
    # Drive every oscillator selector and reference, plus every spare-divider value
    # on the counterfactual large aperture; the real field mapping must never read it.
    selectors={0:(13000000,0,0),1:(16800000,0,0),4:(19200000,0,0),5:(19200000,1,1),
               8:(12000000,0,0),9:(12000000,2,3),12:(26000000,0,0)}
    osc_cases=Counter()
    for m in (field_m,ext):
        for sel in range(16):
            hz,ref,spare=selectors.get(sel,(0,-1,-1))
            for rr in range(4):
                for ss in range(4) if m is ext else (0,):
                    m.mm[0,0x50]=sel<<28 | rr<<26; m.mm[0,0x55c]=ss<<2; m.events.clear()
                    read_spare=bool(hz and ref==rr and m is ext)
                    result=m.call('ClockM',board)
                    need(result==(hz if rr==ref and (not read_spare or ss==spare) else 0) and
                         [e[0] for e in m.events]==([0x5172,0x51ce] if read_spare else [0x5172]),'oscillator guard')
                    for pc,_,_,v in m.events:
                        (alt_pcs if m is ext else field_pcs).add(pc); counts[pc]+=1; values[pc].add(v)
                    osc_cases['extended' if m is ext else 'field']+=1
    # Vary both candidate bits in both shared status words, with DMA active and idle.
    m=field_m; m.mm[0,0x50]=4<<28; matrix=Counter()
    for bit2 in range(4):
        for bit15 in range(4):
            for channel in (0,1):
                m.mm[0,0x14]=((bit2&1)<<2)|((bit15&1)<<15); m.mm[0,8]=((bit2>>1)<<2)|((bit15>>1)<<15)
                m.mm[9,0]=channel<<31; m.events.clear(); m.domains.clear(); st=m.call('MochaSocAvailable',board)
                sample=bit2==1; busy=sample and channel
                need(st==(BUSY if busy else 0) and m.domains==([9] if sample else []) and
                     [e[2] for e in m.events]==[0x50,0x14,8]+([] if busy else [0x360,0x358,0x10,4]),'H-bank bit truth table')
                matrix['busy' if busy else 'accepted']+=1; matrix['sampled_dma']+=sample
    for idx,en,rst,mask in [(10,0x360,0x358,0x800),(12,0x10,4,I2S)]:
        m.mm.clear(); m.mm[0,0x50]=0; m.mm[0,en]=mask; m.mm[idx,0]=1<<30
        run(m,'active_domain_'+str(idx),'MochaSocAvailable',want=BUSY); need(m.domains==[idx],'wrong active domain')
        m.mm[0,rst]=mask; run(m,'reset_domain_'+str(idx),'MochaSocAvailable',want=0); need(not m.domains,'reset domain sampled')
    for name,osc,hz,seed in [('field_13MHz',0,13000000,0xa5a5a5a5),('field_26MHz',12,26000000,0x5a5a5a5a)]:
        m=make(name); m.hz=hz
        for off in {v[0] for v in READS.values()}-{0x50,0x55c}: m.mm[0,off]=seed
        m.mm[0,0x50]=osc<<28
        run(m,name+'_run','MochaBoardState',3,want=0); need(m.field('socOn',1) and m.field('state')==3,'RUN fixture')
        if osc==0:
            run(m,'field_pause','MochaBoardState',2,want=0); run(m,'field_resume','MochaBoardState',3,want=0)
        for off in (0x1d8,0x3d0,0x3ec,0x49c,0x4a0): m.mm[0,off]^=U32
        run(m,name+'_stop','MochaBoardState',0,want=0); need(not m.field('socOn',1),'STOP fixture')
    m=make('field_failures'); m.wait_fail=True
    run(m,'bus_lock_refused','MochaBusEnter',want=BUSY); need(not m.events,'denied bus event touched CAR')
    m.wait_fail=False; m.bus_busy=True
    run(m,'i2c1_busy','MochaBusEnter',want=BUSY); need([e[0] for e in m.events]==[0x505c,0x506e],'I2C1 busy did not skip divider')
    m.bus_busy=False; m.inject='right-nack'; st=run(m,'i2c1_nack','MochaBoardState',3)
    need(st&0x80000000 and 0x59e4 in {e[0] for e in m.events},'missing transfer reset/re-entry')
    m=make('field_race'); m.mm[9,0]=1<<31
    run(m,'dma_active_after_gates','MochaBoardState',3,want=BUSY)
    need(0x5714 in {e[0] for e in m.events} and 0x53c6 in {e[0] for e in m.events} and
         0x534c not in {e[0] for e in m.events},'unexpected teardown on post-enable busy')
    need(field_pcs==(READS.keys()|WRITES.keys())-{0x51ce} and alt_pcs-field_pcs=={0x51ce},'unreplayed CAR site')
    sites={}
    for pc in sorted(field_pcs|alt_pcs):
        write=pc in WRITES
        if write:
            rd,off,mask,v=WRITES[pc]; action='SET/CLR alias store' if rd is None else 'read-modify-write'
        else: off,mask,action=READS[pc]
        site=dict(**instruction(pc),function=FUNCS[max(f for f in FUNCS if f<=pc)],access='write' if write else 'read',
                  offset=hex(off),width=4,field_mask=hex(mask),action=action,field_reached=pc in field_pcs)
        if write: site.update(incoming=hex(v) if isinstance(v,int) else v,read_rva=hex(rd) if rd else None,
                              observed_written_values=[hex(x) for x in sorted(values[pc])])
        sites[hex(pc)]=site
    car=audit['shared_CAR']; r59={k:int(v,16)-table[0][0] for k,v in car['all_seven_four_byte_words_inside_AUD0'].items()}
    expect={'clock_status':(0x14,[0x5290]),'reset_status':(8,[0x5298]),'clock_set':(0x328,[0x56ec]),
            'reset_clear':(0x30c,[0x5714]),'clock_clear':(0x32c,[]),'reset_set':(0x308,[]),'divider_source':(0x128,[])}
    need(r59=={k:v[0] for k,v in expect.items()} and car['clock_reset_id']==47 and car['mask']=='0x8000','R59 projections')
    compare={}
    for name,(off,pcs) in expect.items():
        hits=[s for s in sites.values() if s['offset']==hex(off) and s['field_reached']]
        need([int(s['rva'],16) for s in hits]==pcs and all(s['field_mask']=='0x4' for s in hits),'shared word '+name)
        compare[name]=dict(offset=hex(off),physical=hex(table[0][0]+off),access=hits[0]['access'] if hits else 'not seen',
                           audio_mask='0x4' if hits else None,rvas=[s['rva'] for s in hits],
                           i2c5_bit_mask=None if name=='divider_source' else car['mask'])
    return dict(mapping_cases=mapping,car_base=dict(raw=hex(table[0][0]),field_length='0x500',slot=0,required_slots=13,
                table_rva='0x6610',car_bytes_context_offset='0xe0',caller_rva='0x32ce',map_iat_rva='0x6074',
                provenance='Raw address matches table index; paired translated 64-bit address + selected length -> MmMapIoSpace(non-cached); returned VA -> board[slot].',
                selected_instructions=[instruction(pc) for pc in (0x2d8c,0x2dc4,0x2dcc,0x2dd0,0x2dd4,0x2de0,0x2df0,0x2dfc,
                                            0x2e00,0x2e04,0x2e08,0x2e0c,0x2e10,0x2e16,0x2e1e,0x2e20,0x2e42)]),
                direct_calls={hex(a):hex(b) for a,b in CALLS.items()},conditional_cases=phases,sites=sites,
                counts=dict(field_sites=len(field_pcs),field_offsets=len({sites[hex(p)]['offset'] for p in field_pcs}),
                            counterfactual_extra_sites=len(alt_pcs-field_pcs),conditional_cases=len(phases)),
                h_bank=dict(cases=32,**matrix,formula='(gate_H & ~reset_H & 4) != 0 samples DMA channel bit31; bit15 toggled independently in both words.'),
                oscillator=dict(cases=dict(osc_cases),selectors={hex(k):list(v) for k,v in selectors.items()},
                                spare_read='Only after a valid selector/ref AND a >=0x560 mapped length. Absent on field 0x500.'),
                r59_words=compare)


def measure(workdir: Path) -> dict:
    """Read frozen inputs; use only temporary WIM scratch under an existing caller directory."""
    need(__debug__,'the inherited fixture requires Python assertions')
    for p in PINS: pin(p)
    old=sys.path[:]
    try:
        raw,audit,source=field(workdir)
        with pefile.PE(data=raw) as pe: result=replay(raw,audit,pe)
    finally:
        sys.path[:]=old
    return dict(schema='mocha.shipped-audio-car/1',source=source,input_sha256=PINS,**result,
                limits=['Only the pinned menu-9 ARMNT and listed entry paths/inputs. No all-path proof for every possible Windows callback, failure or other binary.',
                        'Explicit byte offsets, physical range projection and effective masks do not imply bit-level ownership. Reads fetch all 32 bits; alias stores write a 32-bit mask. Other clock source RMWs are not atomic arbitration.',
                        'Unicorn register windows, kernel imports, IRQ/locks, chip replies, clocks and time are synthetic. No device, OS/VM, transfer on wires, initialization success, firmware concurrency or global CAR handoff measured.',
                        'R59 all seven words remain inside the indivisible field audio resource. Neither absence of an observed bit15 operation nor a passing fixture grants a second mapping, I2C5/DFLL/PMIC authority or an ACPI resource split.'])


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__); parser.add_argument('--json',action='store_true')
    parser.add_argument('--check',action='store_true',help='run checks (default)'); args=parser.parse_args()
    with TemporaryDirectory(prefix='mocha-shipped-car-') as tmp: result=measure(Path(tmp))
    if args.json: print(json.dumps(result,indent=2,sort_keys=True))
    else: print('PASS: {field_sites} signed ARMNT field CAR sites, {field_offsets} offsets; 4/7 shared I2C5 words, audio bit 2 not bit 15. No hardware.'.format(**result['counts']))
