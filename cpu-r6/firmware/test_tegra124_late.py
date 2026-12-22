#!/usr/bin/python3
"""Execute the real late-entry A32 bytes with injected Tegra register snapshots.

This is deliberately not a Tegra CPU_ON/reset/power emulator. No guest files,
network or physical devices. The separate virt_lab exercises actual GIC wakeups.
"""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import unicorn as uc
from unicorn import arm_const as ac

from test_virt import HERE, PFX, BUILDER, require, sha

ENTRY, PAGE, TRACE, OS = 0x81200000, 0x83004000, 0x8300c000, 0x84008000
HID, FLOW, GICD, GICC = 0x70000804, 0x6000702c, 0x50041000, 0x50042000
PARK, MAGIC, A5 = 0x4b524150, 0x3141504d, 0xa5
pack = lambda *words: struct.pack('<'+'I'*len(words), *words)
REGS = [getattr(ac,'UC_ARM_REG_R'+str(i)) for i in range(13)]


def build(work, name, section):
    def run(*args):
        return subprocess.check_output([PFX+args[0], *args[1:]], cwd=work,env=BUILDER,text=True)
    obj = name+'.o'
    run('as','-mcpu=cortex-a15','-o',obj,HERE/(name+'.S'))
    require('There are no relocations' in run('readelf','-rW',obj), 'unexpected relocations: '+obj)
    run('objcopy','-O','binary','--only-section='+section,obj,name+'.bin')
    b = (work/(name+'.bin')).read_bytes()
    require(0 < len(b) <= 0x700 and len(b)%4==0,name)
    return b


def case(late,park,label,expect,aff=1,iface=3,**extra):
    c = dict(page=PAGE,trace=TRACE,magic=MAGIC,z=0,declared_aff=aff,mpidr=0x80000000|aff,
             declared_id=iface,target=1<<iface,dist=1,ctl=1,pmr=0xf0,midr=0x412fc0f1,
             actlr=0x40,sctlr=0x00c50078,cpsr=0x1d3,hidrev=0x4011,cluster=0,
             initial_id=iface,lo=OS,hi=0)
    require(not (set(extra)-set(c)), 'unknown fixture field')
    c.update(extra)
    m=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_ARM)
    m.ctl_set_cpu_model(ac.UC_CPU_ARM_CORTEX_A15)
    for address in (ENTRY,PAGE,TRACE,OS,HID&~0xfff,FLOW&~0xfff,GICD,GICC): m.mem_map(address,4096)
    page=bytearray(bytes([A5])*4096)
    page[:4]=pack(c['initial_id']); page[8:16]=pack(c['lo'],c['hi'])
    page[0x800:0x800+len(park)]=park
    page[0xf00:0xf14]=pack(c['magic'],c['declared_aff'],c['declared_id'],c['trace'],c['z'])
    m.mem_write(PAGE,bytes(page)); m.mem_write(ENTRY,late)
    mmio={HID:c['hidrev'],FLOW:c['cluster'],GICD:c['dist'],GICD+0x800:c['target'],GICC:c['ctl'],GICC+4:c['pmr']}
    for address,val in mmio.items(): m.mem_write(address,pack(val))
    # Unicorn A15 is a single CPU; its MPIDR/ACTLR are read-only. Intercept
    # exactly four decoded MRCs; execute every comparison, load, store, branch
    # and barrier normally. No injected PC branch outcomes or ready flags.
    cp={(0,0,0,0):c['midr'],(0,0,0,5):c['mpidr'],(0,1,0,0):c['sctlr'],(0,1,0,1):c['actlr']}
    writes=[]; reads=[]; terminal=[]
    def code(machine,address,size,_):
        if address==OS:
            terminal.append('os');machine.emu_stop();return
        require(ENTRY<=address<ENTRY+len(late) or PAGE+0x800<=address<PAGE+0x800+len(park),f'{label}: bad PC {address:#x}')
        op=struct.unpack('<I',machine.mem_read(address,4))[0]
        if op==0xe320f003: # WFI: stop at the instruction, never pretend an SGI fired
            terminal.append('hold' if ENTRY<=address<ENTRY+len(late) else 'park');machine.emu_stop();return
        if (op&0xff100f10)==0xee100f10:
            key=(op>>21&7,op>>16&15,op&15,op>>5&7); rt=op>>12&15
            require(key in cp and rt<13, f'{label}: unexpected CP15 read {key,rt}')
            machine.reg_write(REGS[rt],cp[key]);machine.reg_write(ac.UC_ARM_REG_PC,address+4)
    def store(machine,access,address,size,val,_):
        writes.append((address,size,val))
        require((size==4 and address in (PAGE+8,PAGE+12)) or
                (size==4 and TRACE<=address<=TRACE+36 and address%4==0), f'{label}: illegal store {address:#x}')
    def load(machine,access,address,size,val,_):
        if (address&~0xfff) in (HID&~0xfff,FLOW&~0xfff,GICD,GICC):
            require(address in mmio, f'{label}: unexpected MMIO read {address:#x}')
            reads.append(address)
    m.hook_add(uc.UC_HOOK_CODE,code); m.hook_add(uc.UC_HOOK_MEM_WRITE,store); m.hook_add(uc.UC_HOOK_MEM_READ,load)
    m.reg_write(ac.UC_ARM_REG_CPSR,c['cpsr']);m.reg_write(REGS[0],c['page'])
    m.emu_start(ENTRY,0,count=350)
    stage=m.reg_read(REGS[12]); expected=expect if isinstance(expect,str) else 'hold'
    require(terminal==[expected] and stage==(0 if isinstance(expect,str) else expect),f'{label}: {terminal}, stage {stage}')
    if expected=='hold':
        require(not writes,f'{label}: reject wrote {writes}')
    else:
        require([m.reg_read(r) for r in REGS[:4]]==[PAGE,iface,GICC,c['trace']],f'{label}: argument handoff')
        if c['trace']:
            trace=struct.unpack('<10I',m.mem_read(TRACE,40))
            require(trace[0:3]==(PARK,c['mpidr'],c['midr']) and trace[3]&0x3ff==0x1d3 and trace[4:6]==(c['sctlr'],c['ctl']),f'{label}: AP trace')
            require(trace[7]==(1 if expected=='park' else 0),f'{label}: waits')
        else:
            require(m.mem_read(TRACE,4096)==bytes(4096),f'{label}: unused trace')
    expected_writes=[PAGE+8,PAGE+12] if expected=='os' else []
    require([a for a,_,_ in writes if PAGE<=a<PAGE+4096]==expected_writes,f'{label}: mailbox stores')
    if expected=='os':page[8:16]=bytes(8)
    require(m.mem_read(PAGE,4096)==bytes(page),f'{label}: OS/firmware guards')
    return dict(name=label,end=expected,stage=stage,aff0=aff,interface=iface,
                observed_mmio_reads=[hex(a) for a in reads],mmio_writes=0,guest_stores=len(writes))


def test(work):
    late=build(work,'tegra124_late','.text.tegra_late');park=build(work,'parking_v1','.text.park')
    rows=[]
    for a,i in ((1,3),(2,1),(3,2)):
        rows.append(case(late,park,f'aff{a}-distinct-interface{i}-ready','os',a,i))
        rows.append(case(late,park,f'aff{a}-cold-initial-page','park',a,i,initial_id=0xffffffff,lo=0))
    rows.append(case(late,park,'diagnostic-trace-disabled','os',trace=0))
    rows.append(case(late,park,'preserved-mailbox-address-unchanged-on-mismatch','park',initial_id=7))
    tests=[('irq-unmasked',1,dict(cpsr=0x153)),('wrong-mode',1,dict(cpsr=0x1df)),
           ('not-arm-implementer',2,dict(midr=0x422fc0f1)),('not-A15',2,dict(midr=0x412fc091)),
           ('MMU-enabled-input',2,dict(sctlr=0x00c50079)),('D-cache-on',2,dict(sctlr=0x00c5007c)),
           ('I-cache-on',2,dict(sctlr=0x00c51078)),('source-page-unaligned',3,dict(page=PAGE+4)),
           ('source-page-low',3,dict(page=0x70000000)),('source-page-PRAM',3,dict(page=0xf1f00000)),
           ('descriptor-magic',3,dict(magic=0)),('branch-predictor-not-reset-value',3,dict(z=0x800)),
           ('trace-misaligned',3,dict(trace=TRACE+8)),('trace-outside-RAM',3,dict(trace=0x50042000)),
           ('trace-PRAM',3,dict(trace=0xf1f00000)),('aliased-trace',3,dict(trace=PAGE)),
           ('different-Tegra',4,dict(hidrev=0x3510)),('LP-cluster',4,dict(cluster=1)),
           ('uniprocessor',5,dict(mpidr=0xc0000001)),('BSP-not-AP',5,dict(mpidr=0x80000000)),
           ('out-of-range-aff0',5,dict(mpidr=0x80000004)),('different-aff1',5,dict(mpidr=0x80000101)),
           ('mismatched-expected-affinity',5,dict(declared_aff=3)),('ACTLR-SMP-clear',6,dict(actlr=0)),
           ('disabled-distributor',7,dict(dist=0)),('not-one-hot-target',7,dict(target=12)),
           ('target-unavailable',7,dict(target=0)),('wrong-banked-target',7,dict(target=2)),
           ('out-of-range-GICC-interface',7,dict(declared_id=8)),('disabled-GICC',7,dict(ctl=0)),
           ('split-EOImode',7,dict(ctl=0x201)),('all-priorities-masked',7,dict(pmr=0))]
    rows += [case(late,park,k,s,**v) for k,s,v in tests]
    return dict(scope='Unicorn one-core at a time, CP15 reads and Tegra MMIO injected; no board reset, power, broadcast, cache, interrupt-model or Windows evidence. WFI stops before sleep.',
                unicorn=uc.__version__,adapter_bytes=len(late),adapter_sha256=sha(late),parking_sha256=sha(park),
                relocations=0,scope_of_writes='0 MMIO writes; all rejects: 0 memory writes. Success path includes optional RAM trace and OS-slot acknowledge.',
                total=len(rows),rejects=len(tests),accepted=len(rows)-len(tests),rows=rows)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--scratch',type=Path,help='new private directory, or a temporary directory by default')
    a=p.parse_args()
    if a.scratch:
        a.scratch.mkdir(mode=0o700,exist_ok=False); result=test(a.scratch.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='mocha-late-') as d:result=test(Path(d))
    print(json.dumps(result,indent=2))
