#!/usr/bin/env python3
"""Call the production C through native ConfigMgr mocks. No Windows, VM or device."""
import argparse
import ctypes as C
from dataclasses import dataclass, field, replace
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile
from uuid import UUID

HERE = Path(__file__).resolve().parent
U, P = C.c_uint32, C.c_void_p
V = C.POINTER(U)
HID = r'ACPI\MOCH0016'
ACPI = 'ACPI'
DEVICE = 'a45c254e-df1c-4efd-8020-67d146a850e0'
INSTALL = 'a8b865dd-2e3d-4094-ad97-e593a70c75d6'
BIND = ('service', 'setup_class', 'driver_key', 'selected_id', 'inf')
KEYS = {(DEVICE, 3): 'hardware', (DEVICE, 24): 'enum', (DEVICE, 6): 'service',
        (DEVICE, 10): 'setup_class', (DEVICE, 11): 'driver_key', (INSTALL, 8): 'selected_id', (INSTALL, 5): 'inf'}
SIGNATURES = [
    ('CM_Get_Device_ID_List_SizeW', U, [V, P, U]), ('CM_Get_Device_ID_ListW', U, [P, P, U, U]),
    ('CM_Locate_DevNodeW', U, [V, P, U]), ('CM_Get_DevNode_PropertyW', U, [U, P, V, P, V, U]),
    ('CM_Get_DevNode_Status', U, [V, V, U, U]), ('CM_Get_First_Log_Conf', U, [V, U, U]),
    ('CM_Get_Next_Res_Des', U, [V, U, U, V, U]), ('CM_Get_Res_Des_Data_Size', U, [V, U, U]),
    ('CM_Get_Res_Des_Data', U, [U, P, U, U]), ('CM_Free_Res_Des_Handle', U, [U]),
    ('CM_Free_Log_Conf_Handle', U, [U]), ('GetStdHandle', P, [U]), ('WriteFile', C.c_int, [P, P, U, V, P]),
]
# The C forwarding declarations use pointers for opaque test addresses; ULONG remains exactly 32 bits.
C_T = {U: 'U32', P: 'void *', V: 'U32 *', C.c_int: 'int'}
SIGNATURE_C = {
    'CM_Get_Device_ID_List_SizeW': ['U32 *','const W *','U32'], 'CM_Get_Device_ID_ListW': ['const W *','W *','U32','U32'],
    'CM_Locate_DevNodeW': ['U32 *','W *','U32'], 'CM_Get_DevNode_PropertyW': ['U32','const KEY *','U32 *','U8 *','U32 *','U32'],
    'CM_Get_DevNode_Status': ['U32 *','U32 *','U32','U32'], 'CM_Get_First_Log_Conf': ['U32 *','U32','U32'],
    'CM_Get_Next_Res_Des': ['U32 *','U32','U32','U32 *','U32'], 'CM_Get_Res_Des_Data_Size': ['U32 *','U32','U32'],
    'CM_Get_Res_Des_Data': ['U32','void *','U32','U32'], 'CM_Free_Res_Des_Handle': ['U32'], 'CM_Free_Log_Conf_Handle': ['U32'],
    'GetStdHandle': ['U32'], 'WriteFile': ['void *','const void *','U32','U32 *','void *']}


def harness(td):
    lines = ['#define HOST_TEST', '#include "node.c"']
    for n, r, _ in SIGNATURES:
        params = SIGNATURE_C[n]
        formal = ','.join(t+' a'+str(i) for i,t in enumerate(params))
        arglist = ','.join('a'+str(i) for i in range(len(params)))
        lines += [f'{C_T[r]} (*mock_{n})({formal});',
                  f'{C_T[r]} {n}({formal}) {{return mock_{n}({arglist});}}']
    lines.append('U32 run_mock(void) {used=bad_out=errors=exact=0;return probe();}')
    src, so = td/'host.c', td/'host.so'
    src.write_text('\n'.join(lines))
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-O1','-fsanitize=undefined',
                    '-fno-sanitize-recover=all','-fPIC','-shared','-I',HERE,src,'-o',so],check=True)
    lib = C.CDLL(str(so)); lib.run_mock.restype = U;lib.run_mock.argtypes = []
    return lib


def check(ok, why):
    if not ok:
        raise AssertionError(why)


def wide(text):
    return (text+'\0').encode('utf-16le')


def sz(text):
    return (0, 0x12, wide(text))


def multi(*items):
    return (0, 0x2012, b''.join(map(wide,items))+b'\0\0')


def guid(s):
    return (0, 0xd, UUID(s).bytes_le)


SYSTEM = guid('4d36e97d-e325-11ce-bfc1-08002be10318')
DISPLAY = guid('4d36e968-e325-11ce-bfc1-08002be10318')
NONE, DENIED = (37,0,b''), (51,0,b'')
MEM = lambda base: (1,struct.pack('<IIQQII',0,36,base,base+0xffffff,3,0))
IRQ = lambda num,flags=0: (4,struct.pack('<IIIII',0,12,flags,num,1))
SHAPE = (MEM(0x57000000), MEM(0x58000000), IRQ(43), IRQ(71))

def baseprops():
    return {'hardware':multi(r'ACPI\VENDOR',HID.lower()), 'enum':sz('acpi'),
            'service':sz('MochaGpuGate'),'setup_class':SYSTEM,'driver_key':sz('{not-disclosed}\\0007'),
            'selected_id':sz(HID), 'inf':sz('OEM23.INF')}

@dataclass
class Node:
    props: dict = field(default_factory=baseprops)
    status: tuple = (0,10,0xdeadbeef)
    end: tuple|None = None
    res: tuple = SHAPE
    log: int = 0
    bad_data: int = -1
    locate: int = 0
    def change(self, **kw):
        return replace(self,props={**self.props,**kw})


class Model:
    def __init__(self, nodes, **opts):
        self.nodes = nodes; self.opts = opts
        self.names = [wide(r'ACPI\MOCH0016\PRIVATE-'+str(i)) for i in range(len(nodes))]
        self.data = b''.join(self.names)+b'\0\0';self.ptrs={};self.attempt=0
        self.log={};self.rd={};self.status_calls={};self.alloc_nodes=[];self.output=bytearray()
        self.callbacks=[];self.failures=[];self.writes=0;self.opened=self.closed=0

    def query(self,n,*a):
        if n.startswith('CM_Get_Device_ID_List'):
            sizeq = n.endswith('SizeW')
            ptr = a[1] if sizeq else a[0]
            check(C.string_at(ptr,10)==wide('ACPI') and a[-1]==0x101,'present enumerator filter')
            count = len(self.data)//2
            if sizeq:
                a[0][0] = self.opts.get('count',count);return 0
            check(a[2]==count,'UTF-16 list capacity');self.attempt+=1
            if self.attempt<=self.opts.get('races',0):return 26
            addr=a[1];C.memmove(addr,self.data,len(self.data))
            for i,name in enumerate(self.names):self.ptrs[addr]=i;addr+=len(name)
            return 0
        if n=='CM_Locate_DevNodeW':
            out,ptr,flags=a;i=self.ptrs[ptr];check(flags==0 and C.string_at(ptr,len(self.names[i]))==self.names[i],'exact list instance pointer')
            out[0]=i+0x31;return self.nodes[i].locate
        if n=='CM_Get_DevNode_PropertyW':
            dev,key,ty,buf,size,flags=a;i=dev-0x31
            check(0<=i<len(self.nodes) and size[0]==8192 and flags==0,'property ABI')
            k=C.string_at(key,20);name=KEYS[(str(UUID(bytes_le=k[:16])),struct.unpack('<I',k[16:])[0])]
            cr,t,b=self.nodes[i].props.get(name,NONE)
            if cr:return cr
            ty[0]=t;size[0]=len(b)
            if len(b)>8192:return 26
            C.memmove(buf,b,len(b));return 0
        if n=='CM_Get_DevNode_Status':
            s,p,dev,f=a;i=dev-0x31;check(0<=i<len(self.nodes) and f==0,'status ABI');k=self.status_calls.get(i,0)
            self.status_calls[i]=k+1;node=self.nodes[i];cr,status,problem=(node.end if k and node.end else node.status);s[0],p[0]=status,problem;return cr
        if n=='CM_Get_First_Log_Conf':
            out,dev,flags=a;i=dev-0x31;check(0<=i<len(self.nodes) and flags==2,'only ALLOC_LOG_CONF');self.alloc_nodes.append(i)
            if self.nodes[i].log:return self.nodes[i].log
            h=0x100+i;self.log[h]=i;out[0]=h;self.opened+=1;return 0
        if n=='CM_Get_Next_Res_Des':
            out,prev,t,rt,flags=a;check(t==flags==0,'ResType_All')
            if prev in self.log:i,j=self.log[prev],0
            else:i,j=self.rd[prev];j+=1
            if j==len(self.nodes[i].res):return 15
            h=0x1000+i*1000+j;self.rd[h]=i,j;out[0]=h;rt[0]=self.nodes[i].res[j][0];self.opened+=1;return 0
        if n=='CM_Get_Res_Des_Data_Size':
            out,h,f=a;i,j=self.rd[h];check(f==0,'resource width');out[0]=len(self.nodes[i].res[j][1]);return 0
        if n=='CM_Get_Res_Des_Data':
            h,buf,size,f=a;i,j=self.rd[h];b=self.nodes[i].res[j][1];check(f==0 and size==len(b) and size<=8192,'descriptor ABI')
            if j==self.nodes[i].bad_data:return 51
            C.memmove(buf,b,size);return 0
        if n=='CM_Free_Res_Des_Handle':del self.rd[a[0]];self.closed+=1;return 0
        if n=='CM_Free_Log_Conf_Handle':
            i=self.log.pop(a[0]);check(all(v[0]!=i for v in self.rd.values()),'config freed too early');self.closed+=1;return 0
        if n=='GetStdHandle':check(a==(0xfffffff5,),'only STDOUT');return 3256
        if n=='WriteFile':
            h,ptr,num,out,ov=a;check(h==3256 and not ov and 0<num<=256,'invalid stdout call');self.writes+=1
            k=min(num,self.opts.get('short',num));k=0 if self.opts.get('zero') else k
            self.output.extend(C.string_at(ptr,k));out[0]=k;return 1
        raise AssertionError('unmapped API '+n)

    def run(self,lib):
        for n,r,args in SIGNATURES:
            def hook(*a,name=n):
                try:return self.query(name,*a)
                except BaseException as e:self.failures.append((name,repr(e)));return 51
            cb=C.CFUNCTYPE(r,*args)(hook);self.callbacks.append(cb);C.c_void_p.in_dll(lib,'mock_'+n).value=C.cast(cb,P).value
        rc=lib.run_mock();check(not self.failures,self.failures);check(not self.log and not self.rd and self.opened==self.closed,'handle leak')
        return rc,self.output.decode('ascii')


# Independent byte-for-byte report oracles; never fed to the imported functions.
HEX = lambda n: f'0x{n:08x}'
HEAD = ['probe=MochaGpuNode/1', 'target='+HID]

def status(s=10,p=0):
    return ['devnode_flags='+HEX(s),'started='+('yes' if s&8 else 'no'),'driver_loaded_flag='+('yes' if s&2 else 'no'),
            'problem_code='+(HEX(p) if s&1024 else 'none')]

def bind(s='MochaGpuGate',c='System',d='present',m='exact_hardware_id',inf='oem23.inf'):
    return [k+'='+v for k,v in zip(BIND,(s,c,d,m,inf))]

def alloc(mem=2,irq=(43,71),mask=3,other=0,v='two_windows_two_nonedge_irq_shape',fl=()):
    return [s for j,n in enumerate(irq) for s in ('irq_number='+HEX(n),'irq_flags_group='+HEX(fl[j] if fl else 0))]+[
        'memory_count='+HEX(mem),'irq_count='+HEX(len(irq)),'exact_window_mask='+HEX(mask),'other_count='+HEX(other),'allocated='+v]

def node(lines,ord=1):return ['target_ordinal='+HEX(ord)]+lines

def full(lines,n,e,result):
    return '\r\n'.join(HEAD+lines+['present_exact_nodes='+HEX(n),'errors='+HEX(e),'result='+result])+'\r\n'

def scenarios():
    tgt=Node();other=tgt.change(hardware=multi(r'ACPI\MOCH0016X',r'ROOT\MOCH0016'));yes='one_present_target';no='no_present_target';bad='incomplete'
    pos=node(status()+bind()+alloc());good=full(pos,1,0,yes)
    yield 'no_acpi_nodes',[],{},0,full([],0,0,no),[]
    yield 'near_ids_and_shape_only',[other],{},0,full([],0,0,no),[]
    yield 'legacy_tegra3',[tgt.change(hardware=multi(r'ACPI\NVDA0105'))],{},0,full([],0,0,no),[]
    yield 'present_gate_started',[other,tgt],{},0,good,[1]
    yield 'spoof_non_acpi_enumerator',[tgt.change(enum=sz('ROOT'))],{},2,full(['error.enumerator_mismatch='+HEX(24)],0,1,bad),[]
    yield 'missing_hwids_unknown',[tgt.change(hardware=NONE)],{},2,full(['error.missing_hardware_ids='+HEX(3)],0,1,bad),[]
    yield 'denied_hwids_unknown',[tgt.change(hardware=DENIED)],{},2,full(['error.hardware_ids='+HEX(51)],0,1,bad),[]
    for name,val,err in [('hardware_not_list',sz(HID),'property_type_or_size'),('malformed_list_after_match',(0,0x2012,wide(HID)+wide('BROKEN')),'hardware_id_list_format'),('odd_property_bytes',(0,0x2012,b'1'),'property_type_or_size'),('extra_list_after_nul',(0,0x2012,multi(HID)[2]+wide('HIDDEN')),'hardware_id_list_format')]:
        yield name,[tgt.change(hardware=val)],{},2,full(['error.'+err+'='+HEX(3)],0,1,bad),[]
    nb=replace(tgt.change(**{k:NONE for k in BIND}),status=(0,1024,28),log=14)
    unbound=node(status(1024,28)+bind(*['missing']*5)+['allocated=none'])
    yield 'present_unconfigured_problem_28',[nb],{},0,full(unbound,1,0,yes),[0]
    yield 'no_cross_node_join',[replace(tgt,res=SHAPE[:1]),other],{},0,full(node(status()+bind()+alloc(1,(),1,v='different')),1,0,yes),[0]
    for name,rs,expected in [('edge_irq',SHAPE[:2]+(IRQ(43,2),IRQ(71)),alloc(v='different',fl=(2,0))),('duplicate_irq',SHAPE[:3]+(IRQ(43),),alloc(irq=(43,43),v='different')),('extra_resource',SHAPE+((2,b''),),alloc(other=1,v='different')),('shifted_window',(MEM(0x57000001),)+SHAPE[1:],alloc(mask=2,v='different'))]:
        yield name,[replace(tgt,res=rs)],{},0,full(node(status()+bind()+expected),1,0,yes),[0]
    yield 'resource_data_denied',[replace(tgt,bad_data=1)],{},2,full(node(status()+bind()+['error.resource_data='+HEX(51)]+alloc(1,(),1,v='unknown')),1,1,bad),[0]
    yield 'descriptor_truncated',[replace(tgt,res=((1,b'1'),))],{},2,full(node(status()+bind()+['error.resource_format='+HEX(1)]+alloc(0,(),0,v='unknown')),1,1,bad),[0]
    yield 'alloc_access_denied',[replace(tgt,log=51)],{},2,full(node(status()+bind()+['error.allocated_config='+HEX(51),'allocated=unknown']),1,1,bad),[0]
    yield 'status_changed_mid_read',[replace(tgt,end=(0,0,0))],{},2,full(pos+['error.status_changed='+HEX(0)],1,1,bad),[0]
    yield 'problem_code_changed',[replace(tgt,status=(0,1024,28),end=(0,1024,22))],{},2,full(node(status(1024,28)+bind()+alloc()+['error.status_changed='+HEX(1024)]),1,1,bad),[0]
    yield 'status_access_denied',[replace(tgt,status=(51,10,0))],{},2,full(node(['error.devnode_status='+HEX(51),'started=unknown','driver_loaded_flag=unknown','problem_code=unknown']+bind()+alloc()),1,1,bad),[0]
    yield 'duplicate_exact_identity',[tgt,nb],{},2,full(pos+node(unbound[1:],2),2,0,'ambiguous_multiple'),[0,1]
    yield 'list_race_recovery',[tgt],{'races':2},0,good,[0]
    yield 'list_race_exhausted',[tgt],{'races':4},2,full(['error.acpi_list_churn='+HEX(26)],0,1,bad),[]
    yield 'list_limit',[tgt],{'count':65537},2,full(['error.acpi_list_size='+HEX(65537)],0,1,bad),[]
    yield 'disappeared_during_locate',[replace(tgt,locate=13)],{},2,full(['error.locate='+HEX(13)],0,1,bad),[]
    yield 'private_strings_not_disclosed',[tgt.change(service=sz('private\r\nservice'),setup_class=DISPLAY,selected_id=sz(r'ACPI\VENDOR'),inf=sz(r'c:\private\oem3.inf'))],{},0,full(node(status()+bind('other','Display','present','other','present_other')+alloc()),1,0,yes),[0]
    yield 'inbox_basic_display_distinct',[tgt.change(service=sz('BasicDisplay'),setup_class=DISPLAY,inf=sz('display.inf'))],{},0,full(node(status()+bind('BasicDisplay','Display',inf='present_other')+alloc()),1,0,yes),[0]
    yield 'unknown_configured_service',[tgt.change(service=sz('nvlddmkm'),setup_class=DISPLAY,inf=sz('oem4.inf'))],{},0,full(node(status()+bind('nvlddmkm','Display',inf='oem4.inf')+alloc()),1,0,yes),[0]
    bb=bind();bb[:1]=['error.service='+HEX(51),'service=unknown']
    yield 'service_denied',[tgt.change(service=DENIED)],{},2,full(node(status()+bb+alloc()),1,1,bad),[0]
    bb=bind();bb[:1]=['error.string_format='+HEX(6),'service=unknown']
    yield 'service_trailing_text',[tgt.change(service=(0,0x12,wide('MochaGpuGate')+wide('more')))],{},2,full(node(status()+bb+alloc()),1,1,bad),[0]
    yield 'short_writes',[tgt],{'short':9},0,good,[0]
    yield 'zero_progress_stdout',[tgt],{'zero':True},3,'',[0]


def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out',type=Path);args=parser.parse_args()
    results=[]
    with tempfile.TemporaryDirectory() as tmp:
        lib=harness(Path(tmp))
        for name,nodes,opts,exit_code,expected,targets in scenarios():
            model=Model(nodes,**opts);ret,got=model.run(lib)
            check((ret,got)==(exit_code,expected),f'{name}: rc={ret} / {exit_code}\n{got!r}\n!=\n{expected!r}')
            check(model.alloc_nodes==targets,name+': incorrect devnode reached allocated query')
            if opts.get('zero'):check(model.writes==1,'must stop on short-write stall')
            results.append({'case':name,'exit':ret,'allocated_node_indexes':targets,'balanced_handles':model.closed,'stdout':got.splitlines()})
    report={'scope':'Host-compiled production node.c, synthetic ConfigMgr, UBSan. Not a Windows, ARMNT executable, VM, physical board or graphics run.','count':len(results),'source_sha256':hashlib.sha256((HERE/'node.c').read_bytes()).hexdigest(),'cases':results}
    if args.out:
        with args.out.open('x') as f:f.write(json.dumps(report,indent=2)+'\n')
    print(f'{len(results)} host scenarios passed; full stdout, exits, per-node allocation association, balanced handles; UBSan')


if __name__=='__main__':main()
