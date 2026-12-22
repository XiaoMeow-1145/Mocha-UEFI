#!/usr/bin/env python3
"""Exercise linked SPKCHECK Thumb code with modeled calls. Never opens audio, VM or card."""
from pathlib import Path
import hashlib, json, math, struct
import pefile, unicorn
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_ALL, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn import arm_const as arm

HERE=Path(__file__).resolve().parent
R=json.loads((HERE/'build.json').read_text()); image=(HERE/'SPKCHECK.EXE').read_bytes()
def check(ok,msg):
    if not ok: raise ValueError(msg)
check(hashlib.sha256(image).hexdigest()==R['sha256'] and len(image)==R['bytes'],'binary receipt mismatch')
for file,digest in R['sources'].items(): check(hashlib.sha256((HERE/file).read_bytes()).hexdigest()==digest,file+' source digest changed')
PE=pefile.PE(data=image); BASE=PE.OPTIONAL_HEADER.ImageBase
STACK,DATA,CODE=0x10000000,0x11000000,0x12000000
RET=CODE+0xff0; REGS=[arm.UC_ARM_REG_R0,arm.UC_ARM_REG_R1,arm.UC_ARM_REG_R2,arm.UC_ARM_REG_R3]
W=lambda t: (t+'\0').encode('utf-16le')

class Model:
    def __init__(self):
        self.u=u=Uc(UC_ARCH_ARM,UC_MODE_THUMB); u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15);u.reg_write(arm.UC_ARM_REG_FPEXC,1<<30)
        self.h={}; self.names={}; self.offset=0; self.fail=None
        u.mem_map(BASE,PE.OPTIONAL_HEADER.SizeOfImage,UC_PROT_ALL); u.mem_write(BASE,PE.get_memory_mapped_image())
        u.mem_map(STACK,0x8000,UC_PROT_READ|UC_PROT_WRITE); u.mem_map(DATA,0x20000,UC_PROT_READ|UC_PROT_WRITE);u.mem_map(CODE,0x1000,UC_PROT_READ|UC_PROT_EXEC)
        for d in PE.DIRECTORY_ENTRY_IMPORT:
            for imp in d.imports:
                name=imp.name.decode(); self.p32(imp.address,self.stub(name, self.bad(name)))
        u.mem_protect(BASE,PE.OPTIONAL_HEADER.SizeOfImage,UC_PROT_READ|UC_PROT_EXEC)
        u.hook_add(UC_HOOK_CODE,self.cb,begin=CODE,end=CODE+0xfff)
        def memset(a): self.u.mem_write(a[0],bytes([a[1]&255])*a[2]);return a[0]
        def memcpy(a): self.u.mem_write(a[0],bytes(self.u.mem_read(a[1],a[2])));return a[0]
        self.set('memset',memset);self.set('memcpy',memcpy)
        self.set('lstrlenW',lambda a:len(self.wide(a[0]))); self.set('lstrcmpW',lambda a:int(self.wide(a[0])!=self.wide(a[1])))
        self.set('lstrcmpiW',lambda a:int(self.wide(a[0]).upper()!=self.wide(a[1]).upper()))
        self.set('_wcsnicmp',lambda a:int(self.wide(a[0])[:a[2]].upper()!=self.wide(a[1])[:a[2]].upper()))
        def cp(a): self.u.mem_write(a[0],W(self.wide(a[1])[:a[2]-1]));return a[0]
        self.set('lstrcpynW',cp)
    def bad(self,name):
        def f(_a): raise ValueError('unexpected API '+name)
        return f
    def stub(self,name,func):
        addr=CODE+self.offset; self.offset+=2; check(addr<RET,'too many stubs'); self.u.mem_write(addr,b'\x70\x47')
        self.names[name]=addr; self.h[addr]=func; return addr|1
    def set(self,name,func): self.h[self.names[name]]=func
    def patch(self,name,func):
        pc=BASE+R['symbol_rva'][name];self.u.mem_write(pc,b'\x70\x47');self.h[pc]=func;self.u.hook_add(UC_HOOK_CODE,self.cb,begin=pc,end=pc)
    def cb(self,u,pc,_n,_data):
        try:
            args=[u.reg_read(r) for r in REGS];sp=u.reg_read(arm.UC_ARM_REG_SP);args+=list(struct.unpack('<4I',u.mem_read(sp,16)))
            ans=self.h[pc](args);u.reg_write(REGS[0],(ans or 0)&0xffffffff)
        except Exception as error:
            self.fail=error;u.emu_stop()
    def p32(self,at,n): self.u.mem_write(at,struct.pack('<I',n))
    def u32(self,at): return struct.unpack('<I',self.u.mem_read(at,4))[0]
    def wide(self,at):
        raw=bytearray()
        for i in range(512):
            ch=self.u.mem_read(at+i*2,2)
            if ch==b'\0\0': return raw.decode('utf-16le')
            raw.extend(ch)
        raise ValueError('unterminated wide string')
    def call(self,name,*args,count=2500000):
        u=self.u;sp=STACK+0x7f00
        for reg,v in zip(REGS,args):u.reg_write(reg,v)
        u.reg_write(arm.UC_ARM_REG_SP,sp);u.reg_write(arm.UC_ARM_REG_LR,RET|1)
        u.emu_start(BASE+R['symbol_rva'][name]+1,RET,count=count)
        if self.fail: raise self.fail
        check(u.reg_read(arm.UC_ARM_REG_PC)==RET and u.reg_read(arm.UC_ARM_REG_SP)==sp,'ARM return '+name)
        return u.reg_read(REGS[0])

def board_case(name,want,ids=None,hw=None,service='MochaAud',cls='{4d36e96c-e325-11ce-bfc1-08002be10318}',version='0.2.0.0',flags=8,problem=0):
    m=Model(); target=r'ACPI\MOCH0002\0'; ids=[target] if ids is None else ids
    multi=lambda x: W('\0'.join(x)+'\0'); data=multi(ids);out=DATA+0x2000
    for key,f in {'GetProcessHeap':lambda a:1,'HeapAlloc':lambda a:DATA+0x5000,'HeapFree':lambda a:1,
                  'CM_Get_Device_ID_List_SizeW':lambda a:m.p32(a[0],len(data)//2),'CM_Get_Device_ID_ListW':lambda a:m.u.mem_write(a[1],data),
                  'CM_Locate_DevNodeW':lambda a:m.p32(a[0],11)}.items():m.set(key,f)
    def value(data,typ,ptr_type,ptr_data,ptr_size):
        check(len(data)<=m.u32(ptr_size),'property capacity');m.p32(ptr_size,len(data));m.p32(ptr_type,typ);m.u.mem_write(ptr_data,data)
    def reg(a):
        v,t={2:(multi(hw if hw is not None else [r'ACPI\MOCH0002']),7),9:(W(cls),1),5:(W(service),1)}[a[1]]
        value(v,t,a[2],a[3],a[4])
    def ver(a):
        check(bytes(m.u.mem_read(a[1],20))==bytes.fromhex('dd65b8a83d2e9440ad97e593a70c75d603000000'),'driver version key')
        value(W(version),18,a[2],a[3],a[4])
    def stat(a): m.p32(a[0],flags);m.p32(a[1],problem)
    m.set('CM_Get_DevNode_Registry_PropertyW',reg);m.set('CM_Get_DevNode_PropertyW',ver);m.set('CM_Get_DevNode_Status',stat)
    m.patch('note',lambda a:0);m.patch('wide_note',lambda a:0)
    rc=m.call('board_id',out);check(rc==want,(name,rc,want))
    if rc==0:check(m.wide(out)==ids[0],name+' instance')
    return name

def gates():
    # Run the released worker, not a parallel implementation of its state machine.
    cases=[('missing',0,10),('wrong_version',0,11),('stack_off',0,12),('no_bound_speaker',0,13),('ambiguous',0,14),('cancel_play',1,16),
           ('timeout_before_play',1,17),('changed_before_stream',2,13),('stream_failed',3,15),('drain_timeout',3,17),('not_heard',4,16),
           ('no_hearing_response',4,17),('changed_after_witness',5,13),('fresh_bound_explicit_hearing',6,0)]
    order=['bind0','ask0','bind1','play','ask1','bind1'];passed=[]
    for name,at,rc in cases:
        m=Model();trace=[]
        def step(s):
            trace.append(s);return rc if len(trace)-1==at else 0
        m.patch('bind_speaker',lambda a:step('bind'+str(a[1])));m.patch('ask_listener',lambda a:step('ask'+str(a[1])));m.patch('play_sequence',lambda a:step('play'))
        m.set('GetCommandLineW',lambda a:DATA+0x100);m.set('CommandLineToArgvW',lambda a:m.p32(a[1],1) or DATA+0x180)
        for n in ('LocalFree','RegCloseKey','CoInitializeEx','CoTaskMemFree','CoUninitialize'):m.set(n,lambda a:0)
        m.set('GetNativeSystemInfo',lambda a:m.u.mem_write(a[0],b'\x05\0'))
        def osver(a):m.p32(a[0]+4,10);m.p32(a[0]+12,15035)
        m.set('RtlGetVersion',osver);m.set('RegOpenKeyExW',lambda a:m.p32(a[4],12))
        got=m.call('worker',0);check(got==rc and trace==order[:at+1],(name,got,trace));passed.append(name)
    return passed

def waveform(kind):
    # Check every submitted sample with an independent sine approximation and canaries.
    m=Model(); writer,vt=DATA+0x20,DATA+0x100;buf=DATA+0x8000; m.p32(writer,vt); offset=0
    def get(a):check(a[0]==writer and a[1]==length,'invalid GetBuffer');m.p32(a[2],buf)
    def release(a):check(a[0]==writer and a[1]==length and a[2]==0,'invalid ReleaseBuffer')
    m.p32(vt+3*4,m.stub('GetBuffer',get));m.p32(vt+4*4,m.stub('ReleaseBuffer',release))
    maxerr=0; mins=[0,0];maxs=[0,0];nonzero=[0,0]; digest=hashlib.sha256()
    for offset in range(0,59520,997):
        length=min(997,59520-offset);size=length*2*kind
        m.u.mem_write(buf-4,b'\xa5'*(size+8));check(m.call('queue',writer,kind,offset,length)==0,'queue error')
        check(m.u.mem_read(buf-4,4)==b'\xa5'*4 and m.u.mem_read(buf+size,4)==b'\xa5'*4,'sample overrun')
        raw=bytes(m.u.mem_read(buf,size));digest.update(raw)
        for k,(v,) in enumerate(struct.iter_unpack('<h' if kind==2 else '<f',raw)):
            actual=v if kind==2 else v*32768;check(actual==int(actual),'float PCM granularity');actual=int(actual);ch=k%2;i=offset+k//2
            start=(9600,34560)[ch];j=i-start;expect=0
            if 0<=j<15360:expect=512*min(1,j/480,(15359-j)/480)*math.sin(math.tau*j/(96,64)[ch])
            else:check(actual==0,'wrong channel or nonzero silence')
            err=abs(actual-expect);maxerr=max(maxerr,err);mins[ch]=min(mins[ch],actual);maxs[ch]=max(maxs[ch],actual);nonzero[ch]+=int(actual!=0)
            check(err<4.6 and abs(actual)<=512,(kind,i,ch,actual,expect))
    check(mins==[-512,-512] and maxs==[512,512] and min(nonzero)>14000,'tone dynamic range')
    return dict(kind=kind,frames=59520,peak=512,reference_max_error_codes=round(maxerr,3),bytes_sha256=digest.hexdigest())

def main():
    from fixtures import endpoints, input_cases
    cases=[board_case('r6_board',0),board_case('vendor_form',0,ids=[r'ACPI\VEN_MOCH&DEV_0002\0']),
           board_case('old_version',11,version='0.1.0.0'),board_case('wrong_class',11,cls='not-MEDIA'),board_case('wrong_service',11,service='other'),
           board_case('not_started',11,flags=0),board_case('pnp_problem',11,flags=8|0x400,problem=10),board_case('compatible_id_only',11,hw=[r'ACPI\OTHER']),
           board_case('duplicate',14,ids=[r'ACPI\MOCH0002\0',r'ACPI\MOCH0002\1']),board_case('no_board',10,ids=[]),
           board_case('usb_virtual_lookalikes',10,ids=[r'USB\MOCH0002\0',r'ROOT\MOCH0002\0',r'ACPI\MOCH0002FAKE\0'])]
    result=dict(executable_sha256=R['sha256'],model='Unicorn '+unicorn.__version__+' linked ARMNT Thumb / modeled PnP, COM topology, hearing input, gate callbacks and render buffer',
                board_cases=cases,gate_cases=gates(),endpoint_cases=endpoints(Model,DATA,W,check),input_cases=input_cases(Model,DATA,check),
                waveform=[waveform(2),waveform(4)],
                exclusions='No native Windows session, COM endpoint, physical board, audible sound or real listener. Not a physical pass.')
    (HERE/'regression.json').write_text(json.dumps(result,indent=2)+'\n')
    print('PASS offline replay:',len(cases),'PnP,',len(result['gate_cases']),'gate,',len(result['endpoint_cases']),'COM topology,',
          len(result['input_cases']),'input cases, 59520 stereo frames x2; physical=UNTESTED')

if __name__=='__main__':main()
