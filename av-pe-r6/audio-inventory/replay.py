#!/usr/bin/env python3
"""Exercise the linked Thumb probe. Only OS calls and COM objects are modeled."""
from pathlib import Path
import hashlib
import json
import re
import struct
import uuid
import pefile
import unicorn as uc
from unicorn import arm_const as arm

HERE=Path(__file__).resolve().parent
BUILD=json.loads((HERE/'build.json').read_text())
IMAGE=(HERE/BUILD['image']).read_bytes()
assert hashlib.sha256(IMAGE).hexdigest()==BUILD['sha256']
for source,digest in BUILD['sources'].items():
    assert hashlib.sha256((HERE.parent.parent/source).read_bytes()).hexdigest()==digest
PE=pefile.PE(data=IMAGE); BASE=PE.OPTIONAL_HEADER.ImageBase
DATA,STACK,CODE=0x11000000,0x12000000,0x13000000
RET=CODE+0xffc; R=[arm.UC_ARM_REG_R0,arm.UC_ARM_REG_R1,arm.UC_ARM_REG_R2,arm.UC_ARM_REG_R3]
GUIDS=['6994ad04-93ef-11d0-a3cc-00a0c9223196','65e8773e-8f56-11d0-a3b9-00a0c9223196',
       'dda54a40-1e4c-11d1-a050-405705c10000','eb115ffc-10c8-4964-831d-6dcb02e6f23f']
BOARD='ACPI\\MOCH0002\\0'; HR=0x80004005
W=lambda s:(s+'\0').encode('utf-16le')

def eq(a,b):
    if a!=b: raise AssertionError((a,b))

class Model:
    def __init__(self,real_note=False):
        self.u=u=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_THUMB);u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        u.reg_write(arm.UC_ARM_REG_FPEXC,1<<30)
        u.mem_map(BASE,PE.OPTIONAL_HEADER.SizeOfImage);u.mem_write(BASE,PE.get_memory_mapped_image())
        u.mem_map(DATA,0x20000,uc.UC_PROT_READ|uc.UC_PROT_WRITE);u.mem_map(STACK,0x8000,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
        u.mem_map(CODE,0x1000); self.hooks={};self.api={};self.pos=DATA+0x100;self.slot=CODE
        self.error=None; self.rows=[]
        for module in PE.DIRECTORY_ENTRY_IMPORT:
            for imp in module.imports:
                name=imp.name.decode();ptr=self.stub(lambda a,n=name:self.unexpected(n));self.api[name]=ptr&~1;self.put(imp.address,ptr)
        u.hook_add(uc.UC_HOOK_CODE,self.dispatch,begin=CODE,end=RET-2)
        self.set('memset',lambda a:u.mem_write(a[0],bytes([a[1]&255])*a[2]) or a[0]);self.set('strlen',lambda a:len(self.text(a[0],4096)))
        self.set('lstrcmpW',lambda a:int(self.wide(a[0])!=self.wide(a[1])))
        self.set('lstrcmpiW',lambda a:int(self.wide(a[0]).lower()!=self.wide(a[1]).lower()))
        self.set('_wcsnicmp',lambda a:int(self.wide(a[0])[:a[2]].lower()!=self.wide(a[1])[:a[2]].lower()))
        self.set('strcmp',lambda a:int(self.text(a[0])!=self.text(a[1])))
        self.set('strncmp',lambda a:int(self.text(a[0])[:a[2]]!=self.text(a[1])[:a[2]]))
        if real_note:
            def vsnprintf(a):
                fmt=self.text(a[2]);values=struct.unpack('<8I',self.u.mem_read(a[3],32));line=self.format(fmt,values).encode()
                if len(line)>=a[1]:return -1
                self.u.mem_write(a[0],line+b'\0');return len(line)
            self.set('_vsnprintf',vsnprintf)
        else:self.patch('note',self.note)
    @staticmethod
    def unexpected(name): raise ValueError('unexpected call: '+name)
    def text(self,p,limit=256):
        return bytes(self.u.mem_read(p,limit)).split(b'\0',1)[0].decode()
    def wide(self,p):
        raw=bytes(self.u.mem_read(p,512));return ''.join(chr(struct.unpack_from('<H',raw,i)[0]) for i in range(0,len(raw),2)).split('\0',1)[0]
    def format(self,fmt,values):
        args=[]
        for i,t in enumerate(re.findall(r'%[0-9]*(?:l)?([sdux])',fmt)):
            v=values[i];args.append(self.text(v) if t=='s' else v-0x100000000 if t=='d' and v&0x80000000 else v)
        return fmt%tuple(args)
    def note(self,a):
        self.rows.append(self.format(self.text(a[0]),a[1:]))
    def put(self,p,x): self.u.mem_write(p,struct.pack('<I',x))
    def new(self,length=128):
        p=self.pos;self.pos+=(length+7)&~7;assert self.pos<DATA+0x20000;return p
    def string(self,s):
        b=W(s);p=self.new(len(b));self.u.mem_write(p,b);return p
    def stub(self,func):
        a=self.slot;self.slot+=2;assert self.slot<RET;self.u.mem_write(a,b'\x70\x47');self.hooks[a]=func;return a|1
    def set(self,name,func): self.hooks[self.api[name]]=func
    def patch(self,name,func):
        a=BASE+BUILD['symbols'][name];self.u.mem_write(a,b'\x70\x47');self.hooks[a]=func
        self.u.hook_add(uc.UC_HOOK_CODE,self.dispatch,begin=a,end=a)
    def obj(self,slots):
        p=self.new();self.put(p,p+4)
        for i,f in slots.items():self.put(p+4+4*i,self.stub(f))
        return p
    def dispatch(self,u,pc,_size,_arg):
        try:
            a=[u.reg_read(r) for r in R]+list(struct.unpack('<6I',u.mem_read(u.reg_read(arm.UC_ARM_REG_SP),24)))
            val=self.hooks[pc](a);u.reg_write(R[0],(val or 0)&0xffffffff)
        except BaseException as e:
            self.error=e;u.emu_stop()
    def call(self,name,*args):
        sp=STACK+0x7d00;self.u.reg_write(arm.UC_ARM_REG_SP,sp);self.u.reg_write(arm.UC_ARM_REG_LR,RET|1)
        for k,v in zip(R,args):self.u.reg_write(k,v)
        for i,v in enumerate(args[4:]):self.put(sp+4*i,v)
        self.u.emu_start((BASE+BUILD['symbols'][name])|1,RET,count=600000)
        if self.error:raise self.error
        eq((self.u.reg_read(arm.UC_ARM_REG_PC),self.u.reg_read(arm.UC_ARM_REG_SP)),(RET,sp))
        return self.u.reg_read(R[0])

def ks_model(m,data=None,fail=None,races=0):
    trace=[];buf=m.new(4096);freed=[]
    def lookup(g,b,flag):
        k=GUIDS.index(str(uuid.UUID(bytes_le=bytes(m.u.mem_read(g,16)))));eq(m.wide(b),BOARD);assert flag in (0,1)
        n=([[2,2],[1,1],[1,1],[1,1]][k][flag]); val=data if data is not None else W('\0'.join('if'+str(i) for i in range(n))+'\0')
        return k,val
    def size(a):
        k,d=lookup(a[1],a[2],a[3]);trace.append(('size',k,a[3]));m.put(a[0],65537 if fail=='limit' else len(d)//2)
        return 13 if fail=='size' else 0
    def read(a):
        nonlocal races
        k,d=lookup(a[0],a[1],a[4]);trace.append(('list',k,a[4]));eq(a[3],len(d)//2)
        if races: races-=1;return 26 # CR_BUFFER_SMALL
        if fail=='list':return 13
        m.u.mem_write(a[2],d);return 0
    m.set('CM_Get_Device_Interface_List_SizeW',size);m.set('CM_Get_Device_Interface_ListW',read)
    m.set('GetProcessHeap',lambda a:99);m.set('HeapAlloc',lambda a:0 if fail=='alloc' else buf)
    m.set('HeapFree',lambda a:freed.append(a[2]) or 1)
    return trace,freed

def mm_model(m,states=(),fail=None):
    releases=[];items=[];seen=[]
    for state in states:
        def get(a,value=state):
            if value=='fail':return HR
            m.put(a[1],value);return 0
        def form(a): # Headphones: an active system device must not be mistaken for the board route.
            eq(bytes(m.u.mem_read(a[1],20)),uuid.UUID('1da5d803-d492-4edd-8c23-e0c0ffee7f0e').bytes_le+bytes(4))
            m.u.mem_write(a[2],struct.pack('<HHHHII',19,0,0,0,3,0));return 0
        store=m.obj({2:lambda a:1,5:form})
        items.append(m.obj({2:lambda a:releases.append(a[0]) or 1,4:lambda a,p=store:m.put(a[2],p),6:get}))
    def item(a):
        if fail=='item':return HR
        m.put(a[2],0 if fail=='null' else items[a[1]]);return 0
    col=m.obj({2:lambda a:releases.append(a[0]) or 1,3:lambda a:m.put(a[1],257 if fail=='limit' else len(items)) or (HR if fail=='count' else 0),4:item})
    active=[ep for ep,state in zip(items,states) if state==1]
    acol=m.obj({2:lambda a:1,3:lambda a:m.put(a[1],len(active)),4:lambda a:m.put(a[2],active[a[1]])})
    def enum(a):
        seen.append((a[1],a[2]));assert a[1]==0 and a[2] in (1,15) # eRender; active vs all, never capture
        if fail=='enum':return HR
        m.put(a[3],col if a[2]==15 else acol);return 0
    en=m.obj({2:lambda a:releases.append(a[0]) or 1,3:enum})
    return en,col,items,releases,seen

class Exit(Exception): pass

def check_delivery(m,rc,quiet):
    stdout=[];screen=[];args=[m.string('SPKDIAG.EXE')]
    if quiet:args.append(m.string('--stdout'))
    argv=m.new();
    for i,s in enumerate(args):m.put(argv+4*i,s)
    m.set('GetCommandLineW',lambda a:args[0]);m.set('CommandLineToArgvW',lambda a:m.put(a[1],len(args)) or argv)
    m.set('LocalFree',lambda a:0);m.set('CreateThread',lambda a:97);m.set('WaitForSingleObject',lambda a:0)
    m.set('GetExitCodeThread',lambda a:m.put(a[1],rc) or 1);m.set('CloseHandle',lambda a:1);m.set('GetCurrentProcess',lambda a:98)
    def write(a):stdout.append(bytes(m.u.mem_read(a[1],a[2])).decode());m.put(a[3],a[2]);return 1
    m.set('GetStdHandle',lambda a:99);m.set('WriteFile',write)
    def message(a):
        assert 'no sound tested' in m.text(a[2]);screen.append(m.text(a[1],4096));return 1
    m.set('MessageBoxA',message)
    def exit_(a):raise Exit(a[1])
    m.set('TerminateProcess',exit_)
    try:m.call('mainCRTStartup')
    except Exit as e:eq(e.args[0],rc)
    else:raise AssertionError('main did not exit')
    eq(len(screen),int(not quiet));stdout=''.join(stdout)
    assert stdout.endswith('SPKDIAG status=SNAPSHOT_ONLY rc=20\r\n'),stdout
    return screen,stdout

def once():
    out=[]
    for name,d,size,want in [('empty',b'\0\0',1,0),('two',W('a\0b\0'),5,2),('only-one-terminator',W('a'),2,-1),('unterminated',b'a\0',1,-1),('zero-size',b'\0\0',0,-1)]:
        m=Model();p=m.new(16);m.u.mem_write(p,d);eq(m.call('count_multisz',p,size),want&0xffffffff);out.append('multi:'+name)
    for name,d,f,n,want,lists,fr in [('empty',W(''),None,0,0,1,1),('two',W('a\0b\0'),None,0,2,1,1),('size-error',None,'size',0,-1,0,0),
        ('oversize',None,'limit',0,-1,0,0),('no-memory',None,'alloc',0,-1,0,0),('list-error',None,'list',0,-1,1,1),('race-recovered',None,None,1,2,2,2),
        ('race-exhausted',None,None,3,-1,3,3),('malformed',W('a'),None,0,-1,1,1)]:
        m=Model();trace,freed=ks_model(m,d,f,n);g=m.new();m.u.mem_write(g,uuid.UUID(GUIDS[0]).bytes_le)
        label=m.new();m.u.mem_write(label,b'Audio\0');mode=m.new();m.u.mem_write(mode,b'present\0')
        eq(m.call('iface_count',g,m.string(BOARD),0,label,mode),want&0xffffffff);eq(sum(t[0]=='list' for t in trace),lists);eq(len(freed),fr)
        if want<0: assert m.rows
        out.append('CM:'+name)
    for name,states,fail,want,required in [('empty',[],None,1,'All render devices (system-wide): 0'),('all-states',[1,2,4,8],None,1,'active=1  disabled=1  not-present=1'),
        ('inactive-only',[2,8],None,1,'active=0  disabled=1  not-present=0'),('bad-mask',[3],None,0,'state=0x00000003'),('state-unavailable',['fail'],None,0,'HR=0x80004005'),
        ('item-unavailable',[1],'item',0,'#0 item HR=0x80004005'),('null-item',[1],'null',0,'#0 item HR=0x00000000'),('count-failed',[],'count',0,'count HR=0x80004005'),
        ('limit',[],'limit',0,'count exceeds limit: 257'),('enum-failed',[],'enum',0,'enum all HR=0x80004005')]:
        m=Model();en,col,items,releases,seen=mm_model(m,states,fail);eq(m.call('render_snapshot',en),want);eq(seen,[(0,15)])
        assert required in '\n'.join(m.rows),m.rows
        eq(releases,([] if fail=='enum' else ([] if fail in ('item','null') else items)+[col]))
        out.append('MM:'+name)
    for name,build,mini,directory,drive,dos,b,s,states,want in [
        ('complete',15035,1,'X:\\Windows',6,'',0,0,[1,2,4,8],20),('fallback-ram',15035,1,'X:\\Windows',3,'\\Device\\RamdiskVolume1',0,0,[],20),
        ('other-build',19041,1,'X:\\Windows',6,'',0,0,[],22),('not-pe',15035,0,'X:\\Windows',6,'',0,0,[],22),
        ('wrong-path',15035,1,'C:\\Windows',6,'',0,0,[],22),('not-ram',15035,1,'X:\\Windows',3,'\\Device\\Harddisk1',0,0,[],22),
        ('board-guard',15035,1,'X:\\Windows',6,'',11,0,[],21),('services-unavailable',15035,1,'X:\\Windows',6,'',0,12,[],21),
        ('unknown-state',15035,1,'X:\\Windows',6,'',0,0,[16],21)]:
        m=Model(real_note=name in ('complete','fallback-ram'));m.set('GetNativeSystemInfo',lambda a:m.u.mem_write(a[0],b'\x05\x00'))
        def osver(a):m.put(a[0]+4,10);m.put(a[0]+8,0);m.put(a[0]+12,build)
        m.set('RtlGetVersion',osver);m.set('RegOpenKeyExW',lambda a:0 if mini else 2);m.set('RegCloseKey',lambda a:0)
        m.set('GetSystemWindowsDirectoryW',lambda a:m.u.mem_write(a[0],W(directory)) or len(directory));m.set('GetDriveTypeW',lambda a:drive)
        m.set('QueryDosDeviceW',lambda a:m.u.mem_write(a[1],W(dos)) or len(dos)+1)
        m.patch('board_id',lambda a:m.u.mem_write(a[0],W(BOARD)) or b);m.patch('stack_running',lambda a:s)
        trace,freed=ks_model(m);en,col,items,releases,seen=mm_model(m,states);m.set('CoInitializeEx',lambda a:0)
        m.set('CoCreateInstance',lambda a:m.put(a[4],en));m.set('CoUninitialize',lambda a:0)
        m.set('CoTaskMemFree',lambda a:0);m.set('PropVariantClear',lambda a:0)
        eq(m.call('collect',0),want)
        eq([t[1:] for t in trace if t[0]=='list'],[(k,flag) for k in range(4) for flag in (0,1)] if want!=22 and not b else [])
        expected=[(0,15)] if want!=22 and not s else []
        if expected and not b:expected.append((0,1))
        eq(seen,expected);out.append('worker:'+name)
        if name in ('complete','fallback-ram'):
            screen,stdout=check_delivery(m,want,name=='fallback-ram')
            body=stdout if not screen else screen[0]
            assert 'Board KS interfaces:' in body and 'All render devices (system-wide):' in body,body
            assert 'EPCHK index=0 step='+('FORM_VALUE' if name=='complete' else 'NO_ACTIVE')+' hr=NA' in body,body
            assert 'Preflight rc=13' in body and 'SPK_RESULT' not in stdout
            out.append('delivery:'+('touch' if screen else 'stdout'))
    return out

if __name__=='__main__':
    passed=once();print('Passed',len(passed),'linked ARMNT cases. No native Windows, PnP, COM, physical board or sound.')
    (HERE/'replay.json').write_text(json.dumps(dict(sha256=BUILD['sha256'],engine='Unicorn '+uc.__version__,cases=passed,
        script_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),hardware=False),indent=2)+'\n')
