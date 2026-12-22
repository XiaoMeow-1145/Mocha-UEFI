"""Run the linked client, acquisition and six-transfer sampler; only the board and WDF are models."""
from collections import Counter
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory

import open_check as op

spb, rt, need = op.spb, op.rt, op.need
HERE = Path(__file__).resolve().parent
SAMPLE, LAYOUT = 'MochaPmicSampleAssigned', 'MochaSampleTestAbi'
PIN, UNPIN = rt.CB+0x10, rt.CB+0x14
CALLS = {rt.CB+0x20+i*4: (name, slot) for i,(name,slot) in enumerate(op.SLOTS.items())}
OWNER, REQ, RAW, CM = [rt.DATA+n for n in (0,0x20,0x100,0x200)]
DEST = rt.OUT+rt.PAGE-28
COOKIE, CHILD, BUS = 0x73334000, 0x71111000, 0x72222000
VIEW = (1, 3, 0, 1, 26, 0, 700000)
ZERO = (0,)*7
FULL = list(zip(spb.SEQUENCE, (0,0x71,26,26,0x71,0), (0,)*6, (2,)*6))
ARM_C = ['--target=thumbv7-pc-windows-msvc','-mcpu=cortex-a15','-mfpu=none',
         '-mno-unaligned-access','-mno-incremental-linker-compatible','-fno-vectorize',
         '-fno-slp-vectorize','-std=c11','-Wall','-Wextra','-Werror','-O2','-ffreestanding','-fno-builtin']


def build(w):
    evidence = op.build(w)
    for name in ('sample','layout_fixture'):
        subprocess.run([op.kit.CC,*ARM_C,'-c',HERE/(name+'.c'),'-o',name+'.obj'],cwd=w,check=True)
    pub = (SAMPLE,spb.READ)
    data = (LAYOUT,op.ABI,spb.ABI,op.TABLE_PTR,op.GLOBAL_PTR)
    link = [op.kit.LD,'/dll','/noentry','/nodefaultlib','/machine:arm','/subsystem:console',
            '/nxcompat','/dynamicbase','/timestamp:0','/out:transaction.dll','sample.obj','open.obj',
            'state.obj','spb_read.obj','open_fixture.obj','spb_fixture.obj','layout_fixture.obj',
            *('/export:'+s for s in pub), *('/export:'+s+',DATA' for s in data)]
    subprocess.run(link,cwd=w,check=True)
    return evidence


class Transaction(spb.Replay):
    def __init__(self,path):
        ulib = rt.uc
        self.u = u = ulib.Uc(ulib.UC_ARCH_ARM,ulib.UC_MODE_THUMB|ulib.UC_MODE_LITTLE_ENDIAN)
        with rt.pefile.PE(str(path)) as pe:
            h = pe.OPTIONAL_HEADER; base = h.ImageBase
            need((pe.FILE_HEADER.Machine,h.Magic,h.AddressOfEntryPoint)==(0x1c4,0x10b,0)
                 and (h.DllCharacteristics & 0x140) == 0x140
                 and all(not h.DATA_DIRECTORY[i].Size for i in (1,4,9,13)), 'unexpected linked ARMNT image')
            self.sym={s.name.decode():base+s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if not s.forwarder}
            need(set(self.sym)=={SAMPLE,spb.READ,LAYOUT,op.ABI,spb.ABI,op.TABLE_PTR,op.GLOBAL_PTR},'linked exports')
            u.mem_map(base,h.SizeOfImage,ulib.UC_PROT_READ); u.mem_write(base,pe.get_memory_mapped_image())
            for s in pe.sections:
                if s.Characteristics & 0x20000000:
                    need(not s.Characteristics & 0x80000000, 'writable linked code')
                    n=(max(s.Misc_VirtualSize,s.SizeOfRawData)+rt.PAGE-1)&-rt.PAGE
                    u.mem_protect(base+s.VirtualAddress,n,ulib.UC_PROT_READ|ulib.UC_PROT_EXEC)
        for name,expected in [(LAYOUT,(16,48,8,28,0,16,20,28,40,44)),(op.ABI,op.ABI_WORDS),(spb.ABI,spb.ABI_WORDS)]:
            need(self.words(self.sym[name],len(expected))==tuple(expected),'ARM layout mismatch: '+name)
        for p in (rt.DATA,spb.TABLE): u.mem_map(p,rt.PAGE,ulib.UC_PROT_READ)
        for p in (rt.OUT,rt.STACK): u.mem_map(p,rt.PAGE,ulib.UC_PROT_READ|ulib.UC_PROT_WRITE)
        for p in (rt.STOP,rt.CB): u.mem_map(p,rt.PAGE,ulib.UC_PROT_READ|ulib.UC_PROT_EXEC)
        for pc in [spb.SEND,PIN,UNPIN,*CALLS]:
            u.mem_write(pc,b'\x70\x47');u.hook_add(ulib.UC_HOOK_CODE,self.boundary,begin=pc,end=pc)
        for pc,(_,slot) in CALLS.items(): u.mem_write(spb.TABLE+4*slot,rt.P32(pc|1))
        u.mem_write(spb.TABLE+4*186,rt.P32(spb.SEND|1));u.mem_write(self.sym[op.TABLE_PTR],rt.P32(spb.TABLE))
        u.mem_write(self.sym[op.GLOBAL_PTR],rt.P32(spb.GLOBAL));u.mem_write(OWNER,rt.P32(PIN|1,UNPIN|1))
        pc=self.sym[spb.READ]&~1;u.hook_add(ulib.UC_HOOK_CODE,self.at_entry,begin=pc,end=pc)
        self.pinned=False;self.object=None;self.lease=None;self.serial=0;self.sends=0;self.composed=True
        self.counts=Counter();self.opened_paths=[]

    def boundary(self,u,pc,size,data):
        a,b,c,d=[u.reg_read(r) for r in rt.ARG]
        if pc==spb.SEND:
            need(self.pinned and self.object=='open','SPB transfer without an open and pinned target')
            return spb.Replay.dispatch(self,u,pc,size,data)
        rc=0
        if pc==PIN:
            need(a==COOKIE and not self.pinned and self.object is None,'invalid pin')
            self.trace.append('pin');rc=self.grant
            if rc==1:
                self.pinned=True;self.counts['pins_granted']+=1
                u.mem_write(b,rt.P32(*self.binding))
        elif pc==UNPIN:
            need(a==COOKIE and self.pinned and self.object is None and self.lease is None,'unpin before cleanup')
            self.trace.append('unpin');self.pinned=False;self.counts['unpins']+=1
        else:
            name,_=CALLS[pc];self.trace.append(name)
            need(self.pinned and a==spb.GLOBAL,'WDF outside pinned binding')
            if name in ('count','descriptor'):
                need(b==self.binding[4] and self.object is None,'not the pinned translated list')
                if name=='count': rc=self.cmcount
                else:
                    need(c==0 and self.cmcount==1,'unexpected descriptor lookup');rc=CM
            elif name=='create':
                need(b==self.binding[0] and self.object is None and self.words(c,1)==(32,)
                     and self.words(c+20,1)==(b,) and self.words(d,1)==(0,), 'wrong target parent or owner slot')
                rc=self.create_status
                if not rc:
                    self.serial+=1;self.target=0x78a00000+0x100*self.serial
                    u.mem_write(d,rt.P32(self.target));self.object='created';self.counts['created']+=1
            else:
                need(b==self.target,'wrong target or cached handle')
                if name=='open':
                    need(self.object=='created' and self.words(c,2)==(80,2) and self.words(c+36,1)==(op.ACCESS,), 'open params')
                    n,cap,ptr=struct.unpack('<HHI',u.mem_read(c+28,8))
                    path=op.PREFIX+('%08x%08x'%(self.binding[6],self.binding[5]))
                    need((n,cap)==(74,76) and bytes(u.mem_read(ptr,cap))==(path+'\0').encode('utf-16-le'), 'wrong full ID or prefix')
                    rc=self.open_status
                    if not rc:
                        self.lease=self.target;self.object='open';self.counts['opened']+=1;self.opened_paths.append(path)
                elif name=='close':
                    need(self.object=='open' and self.lease==b,'close without current lease')
                    self.object='closed';self.lease=None;self.counts['closed']+=1
                elif name=='delete':
                    need(self.object in ('created','closed') and self.lease is None,'delete while open')
                    self.object=None;self.counts['deleted']+=1
                else: raise AssertionError(name)
        for r in rt.ARG[1:]:u.reg_write(r,0xd15ea5ed)
        u.reg_write(rt.ARG[0],rc)

    def run_case(self,label,raw,binding,request,events,status,*,rows=(),view=ZERO,grant=1,cm=None,
                 create_status=0,open_status=0,cmcount=1):
        self.binding=(*binding,RAW,len(raw));self.grant=grant;self.pending=list(rows)
        self.create_status=create_status;self.open_status=open_status;self.cmcount=cmcount
        self.u.mem_write(REQ,rt.P32(*request));self.u.mem_write(RAW,raw)
        lo,hi=cm if cm is not None else binding[5:7]
        self.u.mem_write(CM,struct.pack('<B3xBB2xII',132,2,1,lo,hi));self.u.mem_write(rt.OUT,spb.SENTINEL)
        rc=self.call(SAMPLE,[OWNER,COOKIE,REQ,DEST]); msg=label+': '+repr((rc,self.trace))
        need(rc==status and self.trace==events and not self.pending and self.object is None and
             not self.pinned and self.lease is None,msg)
        need(bytes(self.u.mem_read(rt.OUT,rt.PAGE))==spb.SENTINEL[:-28]+rt.P32(*view),'view: '+msg)
        self.counts['cases']+=1;self.counts['valid_views']+=int(rc==0)


def measure(workdir,wire):
    with TemporaryDirectory(prefix='linked-',dir=workdir) as td:
        w=Path(td);build(w);h=spb.sha(w/'transaction.dll');size=(w/'transaction.dll').stat().st_size
        m=Transaction(w/'transaction.dll');raw=bytes.fromhex(wire['fixture']['descriptor_hex'])
        pre=['pin','count','descriptor','create','open'];post=['close','delete','unpin']
        req=(CHILD,BUS,23,1);b=(*req,0x51111000,0xfa310021,0xba510007,0x7000d000,256,1)
        def test(name,events,rc,*,desc=raw,bound=b,asked=req,**kw):
            m.run_case(name,desc,bound,asked,events,rc,**kw)
        test('D0: first',pre+list(spb.SEQUENCE)+post,0,rows=FULL,view=VIEW)
        test('D0 exited',['pin'],33,grant=0)
        req2=(*req[:3],2);b2=(*req2,0x51112000,b[5],b[6]+1,*b[7:])
        test('old epoch after resume',['pin','unpin'],34,bound=b2)
        test('new epoch, old CM ID',['pin','count','descriptor','unpin'],36,asked=req2,bound=b2,cm=b[5:7])
        test('new epoch, reassigned',pre+list(spb.SEQUENCE)+post,0,rows=FULL,view=VIEW,asked=req2,bound=b2)
        need(len(set(m.opened_paths))==2,'resume reused old ID')
        for key,v in wire['variants'].items():
            test(key,['pin','unpin'],35,desc=bytes.fromhex(v['descriptor_hex']))
        test('no CM connection',['pin','count','unpin'],36,cmcount=0)
        test('create refused',pre[:4]+['unpin'],36,create_status=0xc0000001)
        test('open refused',pre+['delete','unpin'],36,open_status=0xc0000022)
        for i in range(6):
            rows=[*FULL[:i],(spb.SEQUENCE[i],0xff,0xc00000b5,2)]
            test('timeout '+str(i),pre+list(spb.SEQUENCE[:i+1])+post,4,rows=rows)
        short=[*FULL[:5],(spb.SEQUENCE[5],0,0,1)]
        test('short last transfer',pre+list(spb.SEQUENCE)+post,4,rows=short)
        drift=[*FULL[:3],(spb.SEQUENCE[3],27,0,2),*FULL[4:]]
        test('two samples differ',pre+list(spb.SEQUENCE)+post,6,rows=drift)
        need(m.counts['created']==m.counts['deleted'] and m.counts['opened']==m.counts['closed'] and
             m.counts['pins_granted']==m.counts['unpins'],'leaked owner or WDF target')
        return {'linked_armnt_sha256':h,'linked_armnt_bytes':size,'counts':dict(m.counts),
                'spb_sequences':m.sends,'timeout_positions':list(range(1,7)),
                'path_before_and_after_resume':m.opened_paths[:2], 'outstanding_targets':0,
                'real_modules':['sample.c','open.c','state.c','spb_read.c'],
                'modeled_boundaries':['private board Pin/Unpin','seven KMDF table entries']}
