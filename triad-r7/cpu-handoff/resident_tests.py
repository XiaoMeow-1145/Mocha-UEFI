"""Instruction tests, not a model of Tegra reset, cache coherence or SGI delivery."""
import struct

import unicorn as uc
from unicorn import arm_const as arm
from build_sd_diagnostic import require

HID, FLOW, GICD, GICC = 0x70000804, 0x6000702c, 0x50041000, 0x50042000
OS, READY, GONE, FAIL = 0xa5000000, 0x31594452, 0x454e4f47, 0x4c494146
ARMED, WAKE = 0x314d5241, (5<<10)|6
MPA1, OWN1, INVALID = 0x3141504d, 0x314e574f, 0xffffffff
REG = [getattr(arm, 'UC_ARM_REG_R'+str(i)) for i in range(13)]

def pack(*u32):
    return struct.pack('<'+'I'*len(u32), *u32)

class AP:
    def __init__(self, raw, sym, aff, iface, **change):
        self.page = p = 0x93002000 + 0x11000 * aff  # intentionally noncontiguous
        self.m = m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        m.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        self.iface = iface
        self.gen = 0x10000 + aff
        self.wait = p + sym['resident_wait']
        self.entry = p + sym['resident_enter']
        cfg = dict(page=p, ident=INVALID, lo=0, hi=0, aff=aff, iface=iface, trace=0, gen=self.gen,
                   ext=OWN1, wake=WAKE, stale_word=None, mode=0x1d3, mpidr=0x80000000|aff, actlr=0x40,
                   sctlr=0x00c50078, hid=0x4011, cluster=0, dist=1, target=1<<iface, ctl=1, pmr=0xf0)
        require(not (change.keys()-cfg.keys()), 'unknown AP fixture')
        cfg.update(change)
        for a in [p, p+4096, OS, HID&~4095, FLOW&~4095, GICD, GICC]:
            m.mem_map(a, 4096)
        buf = bytearray([0xa5])*4096
        buf[:4] = pack(cfg['ident']); buf[8:16] = pack(cfg['lo'], cfg['hi'])
        buf[0x800:0x800+len(raw)] = raw
        buf[0xf00:0xf20] = pack(MPA1,cfg['aff'],cfg['iface'],cfg['trace'],0,cfg['gen'],cfg['ext'],cfg['wake'])
        buf[0xf20:0xf38] = bytes(24)
        if cfg['stale_word'] is not None:
            struct.pack_into('<I',buf,0xf20+4*cfg['stale_word'],1)
        self.initial = bytes(buf)
        m.mem_write(p, self.initial); m.mem_write(p+4096, self.initial)
        m.mem_write(OS, pack(0xe3a05055, 0xe320f000))  # real A32 mov r5,#0x55 then stop
        m.mem_write(OS+0x100, struct.pack('<HH',0x2555,0xbf00))  # Thumb movs r5,#0x55
        self.mmio = {HID:cfg['hid'], FLOW:cfg['cluster'], GICD:cfg['dist'], GICD+0x800:cfg['target'],
                     GICC:cfg['ctl'], GICC+4:cfg['pmr'], GICC+0x18:1023, GICC+12:1023}
        for a, word in self.mmio.items(): m.mem_write(a, pack(word))
        self.cp = {(0,0,0,0):0x412fc0f1,(0,0,0,5):cfg['mpidr'],(0,1,0,0):cfg['sctlr'],(0,1,0,1):cfg['actlr']}
        self.loads = []; self.stores = []; self.term = None; self.mutate = None
        def code(m, pc, size, _):
            if pc in (OS+4, OS+0x102):
                require(m.reg_read(REG[5]) == 0x55 and bool(m.reg_read(arm.UC_ARM_REG_CPSR)&32) == (pc!=OS+4), 'OS entry instruction/state')
                self.term = 'thumb' if pc!=OS+4 else 'arm'; m.emu_stop(); return
            if pc in (OS, OS+0x100): return
            require(p+0x800<=pc<p+0x800+len(raw) and size==4, f'escaped resident: {pc:#x}')
            op = self.word(pc)
            if op == 0xe320f003:  # stop before WFI; test injects an external wake separately
                self.term = 'wait' if pc==self.wait else 'hold'; m.emu_stop(); return
            if (op&0xff100f10)==0xee100f10:
                key = (op>>21&7, op>>16&15, op&15, op>>5&7); rt = op>>12&15
                require(key in self.cp and rt<13, f'unexpected CP15 read: {key}')
                m.reg_write(REG[rt], self.cp[key]); m.reg_write(arm.UC_ARM_REG_PC, pc+4)
        def store(m, access, a, n, value, _):
            require(n==4 and (a in (p+8,p+12,GICC+16) or p+0xf20<=a<p+0xf38 and a%4==0),f'out-of-contract store at {a:#x}')
            self.stores.append((a,value))
        def load(m, access, a, n, value, _):
            require(a in self.mmio or p<=a<p+4096, f'out-of-contract read at {a:#x}')
            self.loads.append(a)
            if self.mutate is not None: self.mutate(a)
        m.hook_add(uc.UC_HOOK_CODE, code); m.hook_add(uc.UC_HOOK_MEM_WRITE, store); m.hook_add(uc.UC_HOOK_MEM_READ, load)
        m.reg_write(arm.UC_ARM_REG_CPSR,cfg['mode']); m.reg_write(REG[0],cfg['page'])

    def word(self, a): return struct.unpack('<I',self.m.mem_read(a,4))[0]

    def run(self, start):
        self.term = None
        self.m.emu_start(start,0,count=420)
        require(self.term is not None,'instruction bound; no WFI or OS acknowledgment')
        return self.term

    def arm(self):
        require(self.run(self.entry)=='wait', 'AP did not reach first WFI')
        p = self.page
        expected = [self.gen, self.cp[(0,0,0,5)],self.iface,p,self.wait,ARMED]
        require(self.stores==list(zip([p+n for n in (0xf24,0xf28,0xf2c,0xf30,0xf34,0xf20)],expected)), 'receipt fields/order')
        require(self.loads.count(p)==1 and self.loads.count(p+8)==1 and self.loads.count(p+12)==1, 'missing cold-slot reads')
        want=bytearray(self.initial); want[0xf20:0xf38]=pack(ARMED,*expected[:-1])
        require(self.m.mem_read(p,4096)==want,'park changed something outside receipt')

    def qualify(self):
        require(self.wake(WAKE&15,WAKE)=='wait' and self.stores==[(GICC+16,WAKE),(self.page+0xf20,READY)], 'expected wake completion/ready, then WFI')
        require(self.word(self.page+0xf20)==READY and all(self.page+off in self.loads for off in (0,8,12)), 'ready without cold mailbox recheck')

    def enter(self):
        self.arm(); self.qualify()

    def request(self, ident, lo, hi=0):
        self.m.mem_write(self.page,pack(ident)); self.m.mem_write(self.page+8,pack(lo,hi))

    def wake(self, hppir=1023, iar=1023):
        require(self.term=='wait','no running AP available to wake')
        self.m.mem_write(GICC+0x18,pack(hppir)); self.m.mem_write(GICC+12,pack(iar))
        self.stores.clear(); self.loads.clear()
        result = self.run(self.wait+4)
        require(self.m.mem_read(self.page+4096,4096)==self.initial, 'neighbor page corrupted')
        return result


def check_resident(raw, symbols):
    def ap(aff=1, iface=3, **kwargs): return AP(raw,symbols,aff,iface,**kwargs)
    cases = []
    for aff,iface,thumb in [(1,3,False),(2,1,True),(3,2,False)]:
        a=ap(aff,iface); a.enter(); dest=OS+0x101 if thumb else OS; a.request(iface,dest)
        before=bytearray(a.m.mem_read(a.page,4096)); before[8:16]=bytes(8); before[0xf20:0xf24]=pack(GONE)
        token=(5<<10)|7
        require(a.wake(7,token)==('thumb' if thumb else 'arm'), 'valid request did not run OS destination')
        require(a.stores==[(GICC+16,token),(a.page+0xf20,GONE),(a.page+8,0),(a.page+12,0)],'handoff/EOIR store order')
        require(a.m.mem_read(a.page,4096)==before,'OS/firmware guards, ID or landing bytes changed')
        cases.append(f'aff{aff}-if{iface}-'+('thumb' if thumb else 'arm'))
    wrongpage=0x93002000 + 0x11000 + 4096
    rejects = dict(neighbor_r0=dict(page=wrongpage), zero_r0=dict(page=0), wrong_affinity=dict(mpidr=0x80000002),
                   wrong_interface=dict(target=2), smp_off=dict(actlr=0), cpu0=dict(mpidr=0x80000000),
                   gicc_split_eoi=dict(ctl=0x201), gicc_masked=dict(pmr=0), lp_cluster=dict(cluster=1),
                   not_tegra124=dict(hid=0x3511), external_trace=dict(trace=wrongpage), no_owner_ext=dict(ext=0),
                   generation_zero=dict(gen=0), reserved_wake_bits=dict(wake=0x2000), wake_not_sgi=dict(wake=16),
                   wake_from_self=dict(wake=(3<<10)|6), preset_cpu_id=dict(ident=3), preset_jump=dict(lo=OS),
                   preset_wide_jump=dict(hi=1), i_cache_on=dict(sctlr=0x00c51078), svc_irq_unmasked=dict(mode=0x153))
    for word in range(6): rejects[f'stale_receipt_word{word}']=dict(stale_word=word)
    for label, change in rejects.items():
        a=ap(**change)
        require(a.run(a.entry)=='hold' and not a.stores and a.m.mem_read(a.page,4096)==a.initial, 'bad reject: '+label)
        if label in ('neighbor_r0','zero_r0'): require(not a.loads, 'wrong entry must reject before first data read')
        cases.append(label)
    for label, hppir, iar, writes in [('no_owner_wake',1023,1023,[]),('wrong_owner',6,(4<<10)|6,[(GICC+16,(4<<10)|6)]),
                                      ('wrong_qualifying_sgi',5,(5<<10)|5,[(GICC+16,(5<<10)|5)]),('spurious_qualify_iar',6,1023,[])]:
        a=ap(); a.arm()
        require(a.wake(hppir,iar)=='wait' and a.stores==writes and a.word(a.page+0xf20)==ARMED,label)
        a.qualify(); cases.append(label)
    for label,ident,lo,hi in [('id_before_owner',3,0,0),('jump_before_owner',INVALID,OS,0),('wide_before_owner',INVALID,0,1)]:
        a=ap();a.arm();a.request(ident,lo,hi)
        require(a.wake(6,WAKE)=='hold' and a.stores==[(GICC+16,WAKE),(a.page+0xf20,FAIL)] and
                a.word(a.page+8)==lo and a.word(a.page+12)==hi,label)
        cases.append(label)
    for label, ident, lo, hi in [('wrong_id',1,OS,0),('zero_target',3,0,0),('null_thumb_target',3,1,0),('wide_target',3,OS,1),('unaligned_arm',3,OS+2,0)]:
        a=ap();a.enter();a.request(ident,lo,hi); before=a.m.mem_read(a.page,4096)
        require(a.wake(2,(6<<10)|2)=='wait' and a.stores==[(GICC+16,(6<<10)|2)] and a.m.mem_read(a.page,4096)==before,label)
        cases.append(label)
    for label,off,new in [('id_changed',0,1),('low_changed',8,OS+0x100),('high_changed',12,1)]:
        a=ap();a.enter();a.request(3,OS); watch=a.page+off
        def mutate(address):
            if address==watch and a.loads.count(watch)==2: a.m.mem_write(watch,pack(new))
        a.mutate=mutate
        require(a.wake()=='wait' and not a.stores and a.word(watch)==new and a.word(a.page+0xf20)==READY, label)
        cases.append(label)
    for label,hppir,iar,expected_iar,end,stores in [
            ('spurious',1023,7,False,'wait',[]),('sgi_spurious_on_ack',7,1023,True,'wait',[]),
            ('unrelated_irq',32,32,False,'hold',['fail']),('unrelated_irq_after_ack',7,32,True,'hold',['eoi','fail'])]:
        a=ap();a.enter()
        require(a.wake(hppir,iar)==end and ((GICC+12 in a.loads)==expected_iar),label)
        want={'eoi':(GICC+16,iar),'fail':(a.page+0xf20,FAIL)}
        require(a.stores==[want[x] for x in stores],label+' MMIO/receipt stores')
        cases.append(label)
    return dict(unicorn=uc.__version__,total=len(cases),cases=cases,success_affinity_interface=[[1,3],[2,1],[3,2]],
                entry_rejects_zero_stores=len(rejects),instruction_model_only=True)
