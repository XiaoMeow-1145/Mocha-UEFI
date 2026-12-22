"""Public Win32 contracts for the normal 15035 RAM console-reader experiment."""
import hashlib
import json
from pathlib import Path
import runpy
import struct
from types import SimpleNamespace
from uuid import UUID

import pefile
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
READER = HERE.parent / 'audio-host-path'
ARM = runpy.run_path(str(ROOT/'cpu-gpu-check/test_arm.py'))
Machine, check = ARM['Machine'], ARM['check']
SP, LR, PC, R0 = ARM['SP'], ARM['LR'], ARM['PC'], ARM['R'][0]
STACK, PAGE, RET = ARM['STACK'], ARM['PAGE'], ARM['RET']
BOARD = r'ACPI\MOCH0002\0'
HID = r'ACPI\MOCH0002'
MEDIA = '4d36e96c-e325-11ce-bfc1-08002be10318'
INSTANCE = ('78c34fc8-104a-4aca-9ea4-524d52996e57',256)
CLASS = ('a45c254e-df1c-4efd-8020-67d146a850e0',10)
VERSION = ('a8b865dd-2e3d-4094-ad97-e593a70c75d6',3)
EXE_SHA = 'c36bf0708e4b3434227f721e3d55dbce891471d9ff207e3718c4808eac639ffb'

def eq(actual, expected, label):
    if actual != expected:
        raise AssertionError(f'{label}: expected {expected!r}, got {actual!r}')

def wide(text): return (text+'\0').encode('utf-16-le')
def digest(data): return hashlib.sha256(data).hexdigest()
def order(a,b): return (a>b)-(a<b)

def executable():
    meta=json.loads((READER/'build.json').read_bytes()); raw=(READER/'AUPATH.EXE').read_bytes()
    eq((digest(raw),meta['sha256'],len(raw),meta['bytes']), (EXE_SHA,EXE_SHA,15872,15872),'field reader')
    with pefile.PE(data=raw) as pe:
        o=pe.OPTIONAL_HEADER; base=o.ImageBase
        eq((pe.FILE_HEADER.Machine,o.Magic,o.Subsystem,o.AddressOfEntryPoint&1),(0x1c4,0x10b,3,1),'ARMNT CUI')
        mods={d.dll.decode().lower():sorted(i.name.decode() for i in d.imports) for d in pe.DIRECTORY_ENTRY_IMPORT}
        eq(mods,{k:sorted(v) for k,v in meta['imports'].items()},'actual imports')
        sections=[(base+s.VirtualAddress,(s.Misc_VirtualSize+PAGE-1)&-PAGE,UC_PROT_READ |
                   (UC_PROT_WRITE if s.Characteristics&0x80000000 else 0) |
                   (UC_PROT_EXEC if s.Characteristics&0x20000000 else 0)) for s in pe.sections]
        return SimpleNamespace(base=base,size=o.SizeOfImage,mem=pe.get_memory_mapped_image(),sections=sections,
                 entry=base+o.AddressOfEntryPoint,imports=[(i.name.decode(),i.address) for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports]),meta

class Platform(Machine):
    def __init__(self,binary,case):
        super().__init__(binary)
        self.case=case; self.worker=0; self.wait_return=0; self.worker_rc=None; self.rc=None
        self.board_checks=0; self.live_heap=set(); self.live_strings=set(); self.svcs=[]; self.stdout=bytearray()
        def api(name,n,fn): self.api(name,n,fn)
        def constant(args,val):
            def f(*given): eq(given,args,'Win32 arguments'); return val
            return f
        api('strlen',1,lambda p:len(self.string(p))); api('lstrlenW',1,lambda p:len(self.ws(p)))
        api('strcmp',2,lambda a,b:order(self.string(a),self.string(b)))
        api('lstrcmpW',2,lambda a,b:order(self.ws(a),self.ws(b)))
        api('lstrcmpiW',2,lambda a,b:order(self.ws(a).lower(),self.ws(b).lower()))
        api('_wcsnicmp',3,lambda a,b,n:order(self.ws(a)[:n].lower(),self.ws(b)[:n].lower()))
        api('lstrcpynW',3,self.wcopy); api('memcmp',3,lambda a,b,n:order(self.read(a,n),self.read(b,n)))
        def copy(dst,src,n): self.write(dst,self.read(src,n)); return dst
        api('memcpy',3,copy)
        api('GetNativeSystemInfo',1,lambda p:self.write(p,struct.pack('<H',5)+bytes(34)))
        api('RtlGetVersion',1,self.version); api('RegOpenKeyExW',5,self.mini_nt)
        api('RegCloseKey',1,constant((0x42,),0)); api('GetSystemWindowsDirectoryW',2,self.windir)
        api('GetDriveTypeW',1,lambda p:6 if self.ws(p)=='X:\\' else 0)
        api('GetProcessHeap',0,constant((),0x45)); api('HeapAlloc',3,self.heap_alloc);api('HeapFree',3,self.heap_free)
        api('OpenSCManagerW',3,constant((0,0,1),0x50));api('OpenServiceW',3,self.open_service)
        api('QueryServiceStatus',2,self.service_status);api('CloseServiceHandle',1,lambda h: int(h in (0x50,0x51,0x52)))
        for name,n,fn in [('CM_Get_Device_ID_List_SizeW',3,self.board_size),('CM_Get_Device_ID_ListW',4,self.board_list),
               ('CM_Locate_DevNodeW',3,self.locate),('CM_Get_Device_IDW',4,self.device_id),
               ('CM_Get_DevNode_Registry_PropertyW',6,self.cm_reg),('CM_Get_DevNode_PropertyW',6,self.cm_prop),
               ('CM_Get_DevNode_Status',4,self.cm_status)]: api(name,n,fn)
        api('CreateThread',6,self.create_thread); api('WaitForSingleObject',2,self.wait_for)
        api('GetExitCodeThread',2,self.exit_code);api('CloseHandle',1,constant((0x71,),1))
        api('GetCurrentProcess',0,constant((),0xffffffff));api('TerminateProcess',2,self.terminate)
        api('WriteFile',5,self.output)

    def ws(self,p): return self.string(p,True)
    def guid(self,p): return str(UUID(bytes_le=self.read(p,16)))
    def key(self,p): return self.guid(p),self.word(p+16)
    def ws_alloc(self,s):
        data=wide(s); p=self.alloc(len(data),data);self.live_strings.add(p);return p
    def co_free(self,p):
        if p: self.live_strings.remove(p)
    def wcopy(self,d,s,n): self.write(d,wide(self.ws(s)[:n-1])); return d
    def version(self,p):
        check(self.word(p)>=276,'version cbSize');self.write(p+4,struct.pack('<III',10,0,15036 if self.case=='wrong-build' else 15035));return 0
    def mini_nt(self,root,name,opt,access,out):
        eq((root,self.ws(name),opt,access),(0x80000002,r'SYSTEM\CurrentControlSet\Control\MiniNT',0,1),'read-only MiniNT');self.setword(out,0x42);return 0
    def windir(self,p,n):
        s=r'X:\Windows';check(n>len(s),'system directory capacity');self.write(p,wide(s));return len(s)
    def heap_alloc(self,h,flags,n):
        eq((h,flags),(0x45,8),'board enumeration heap');p=self.alloc(n);self.live_heap.add(p);return p
    def heap_free(self,h,flags,p): eq((h,flags),(0x45,0),'heap free');self.live_heap.remove(p);return 1
    def open_service(self,h,p,access):
        eq((h,access),(0x50,4),'service query only');s=self.ws(p);self.svcs.append(s);return {'AudioEndpointBuilder':0x51,'Audiosrv':0x52}[s]
    def service_status(self,h,p):
        check(h in (0x51,0x52),'service handle');self.write(p,struct.pack('<7I',0,4,0,0,0,0,0));return 1
    def board_size(self,out,enum,flags):
        eq((self.ws(enum),flags),('ACPI',0x101),'present ACPI only');self.board_checks+=1;self.setword(out,len(BOARD)+2);return 0
    def board_list(self,enum,p,n,flags):
        eq((self.ws(enum),n,flags),('ACPI',len(BOARD)+2,0x101),'board list');self.write(p,wide(BOARD+'\0'));return 0
    def locate(self,out,p,flags):
        eq(self.ws(p),BOARD,'canonical MEDIA instance');check(flags in (0,1),'locate normal/phantom');self.setword(out,0x60);return 0
    def device_id(self,dev,p,n,flags):
        eq((dev,n,flags),(0x60,200,0),'board device ID');self.write(p,wide(BOARD));return 0
    def prop_reply(self,t,p,n,typ,data):
        check(len(data)<=self.word(n),'property capacity');self.write(p,data);self.setword(t,typ);self.setword(n,len(data));return 0
    def cm_reg(self,dev,key,t,p,n,flags):
        eq((dev,flags),(0x60,0),'board registry read');typ,s={2:(7,HID+'\0'),5:(1,'MochaAud'),9:(1,'{'+MEDIA+'}')}[key]
        return self.prop_reply(t,p,n,typ,wide(s))
    def cm_prop(self,dev,key,t,p,n,flags):
        eq((dev,flags),(0x60,0),'board property read'); k=self.key(key)
        if k==CLASS: return self.prop_reply(t,p,n,0x0d,UUID(MEDIA).bytes_le)
        eq(k,VERSION,'driver version key');return self.prop_reply(t,p,n,0x12,wide('0.2.0.1' if self.case=='board-changed' and self.board_checks==2 else '0.2.0.0'))
    def cm_status(self,st,problem,dev,flags):
        eq((dev,flags),(0x60,0),'board status');self.setword(st,8);self.setword(problem,0);return 0
    def create_thread(self,attrs,stack,start,arg,flags,tid):
        eq((attrs,stack,arg,flags,tid),(0,0,0,0,0),'worker arguments');check(start&1 and any(a<=start-1<a+n and prot&UC_PROT_EXEC for a,n,prot in self.b.sections),'worker must be in the linked EXE');self.worker=start;return 0x71
    def wait_for(self,h,ms):
        eq((h,ms),(0x71,20000),'bounded worker wait')
        if self.case=='timeout': return 258
        self.wait_return=self.u.reg_read(LR);self.u.emu_stop()
    def exit_code(self,h,out):
        eq(h,0x71,'worker handle');check(self.worker_rc is not None,'worker must return');self.setword(out,self.worker_rc);return 1
    def output(self,h,p,n,written,overlapped):
        eq((h,overlapped),(0xabc,0),'stdout only');self.stdout.extend(self.read(p,n));self.setword(written,n);return 1
    def terminate(self,h,rc): eq(h,0xffffffff,'self only');self.rc=rc;self.u.emu_stop()
    def run(self):
        u=self.u; u.reg_write(SP,STACK+8*PAGE);u.reg_write(LR,RET|1)
        u.emu_start(self.b.entry,RET,count=200000)
        if self.wait_return:
            main=u.context_save();u.reg_write(SP,STACK+4*PAGE);u.reg_write(LR,RET|1);u.reg_write(R0,0)
            u.emu_start(self.worker,RET,count=1600000)
            eq((u.reg_read(PC),u.reg_read(SP)),(RET,STACK+4*PAGE),'worker returned normally');self.worker_rc=u.reg_read(R0)
            u.context_restore(main);u.reg_write(R0,0);u.emu_start(self.wait_return,RET,count=200000)
        check(self.rc is not None,'no process exit');eq((self.live_heap,self.live_strings),(set(),set()),'released allocations')
        return self.stdout.decode('ascii')
