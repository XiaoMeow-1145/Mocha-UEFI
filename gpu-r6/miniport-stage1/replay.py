#!/usr/bin/python3
"""Execute the final ARMNT SYS, with only explicit OS/KMDF boundary calls modeled."""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import itertools
import json
from pathlib import Path
import re
import struct

import pefile
import unicorn as uc
from unicorn import arm_const as reg

HERE = Path(__file__).resolve().parent
OK, WRONG_ID, CONFIG, INVALID, GONE = 0, 0xc000000e, 0xc0000182, 0xc0000184, 0xc0000056
DENY, UNSUPPORTED, SMALL, NOMEM = 0xc0000022, 0xc0000010, 0xc0000023, 0xc000009a
IDLE, PREPARED, D0, REMOVED = range(4)
STUB, DATA, STACK, STOP = 0x1000000, 0x2000000, 0x3000000, 0x1010000
TABLE, GLOBALS, DRIVER, PATH = DATA, DATA+0x1000, DATA+0x2000, DATA+0x3000
INIT, DEV, CONTEXT, REQUEST = DATA+0x4000, DATA+0x5000, DATA+0x6000, DATA+0x7000
RAW, TRANS, RAW_BLOCK, TRANS_BLOCK = DATA+0x8000, DATA+0x9000, DATA+0xa000, DATA+0xb000
ARGS = [getattr(reg,'UC_ARM_REG_R'+str(i)) for i in range(4)]
ID = 'ACPI\\MOCH0016'
PNP = {'EvtDevicePrepareHardware':'GatePrepare','EvtDeviceReleaseHardware':'GateRelease',
       'EvtDeviceD0Entry':'GateEnter','EvtDeviceD0Exit':'GateExit','EvtDeviceQueryRemove':'GateQueryRemove',
       'EvtDeviceQueryStop':'GateQueryStop','EvtDeviceSurpriseRemoval':'GateSurprise'}


def need(ok, detail):
    if not ok:
        raise RuntimeError(str(detail))


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def utf(s):
    return s.encode('utf-16le')


class Machine:
    def __init__(self, package):
        self.a = json.loads((package/'arm-layout.json').read_text())
        self.pe = pefile.PE(str(package/'MochaGpuGate.sys'))
        self.sym = {n:int(addr,16) for n,addr in re.findall(r'^\s*[0-9a-fA-F]{4}:[0-9a-fA-F]{8}\s+(\S+)\s+([0-9a-fA-F]{16})\b',
                                                            (package/'MochaGpuGate.map').read_text(), re.M)}
        self.u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB | uc.UC_MODE_LITTLE_ENDIAN)
        u = self.u
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.size = self.pe.OPTIONAL_HEADER.SizeOfImage
        u.mem_map(self.base, self.size, uc.UC_PROT_READ)
        u.mem_write(self.base,bytes(self.pe.get_memory_mapped_image()))
        for s in self.pe.sections:
            flags = uc.UC_PROT_READ
            if s.Characteristics & 0x20000000: flags |= uc.UC_PROT_EXEC
            if s.Characteristics & 0x80000000: flags |= uc.UC_PROT_WRITE
            start = self.base+s.VirtualAddress
            size = (max(s.Misc_VirtualSize,s.SizeOfRawData)+4095)&~4095
            if size: u.mem_protect(start,size,flags)
        u.mem_map(STUB,0x2000,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
        u.mem_map(STOP,0x1000,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
        u.mem_write(STOP,b'\x00\xbf')
        u.mem_map(DATA,0x10000,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
        u.mem_map(STACK,0x10000,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
        u.reg_write(reg.UC_ARM_REG_C1_C0_2, u.reg_read(reg.UC_ARM_REG_C1_C0_2) | 0xf00000)
        u.reg_write(reg.UC_ARM_REG_FPEXC, 0x40000000)
        self.stubs = {}
        for name,idx in self.a.items():
            if name.startswith('Wdf') and name != 'WdfFalse':
                self.put(TABLE+4*idx,self.stub(name))
        for dll in self.pe.DIRECTORY_ENTRY_IMPORT:
            for sym in dll.imports:
                self.put(sym.address,self.stub(sym.name.decode()))
        self.put(self.sym['__security_cookie'],0x2017cafe)  # modeled loader cookie, not a secret
        self.calls = Counter()
        self.executed = Counter()
        self.instructions = 0
        self.byaddr = {v:n for n,v in self.sym.items() if n.startswith('Gate') or n in ('FxDriverEntry','DriverEntry')}
        self.entry = self.base+self.pe.OPTIONAL_HEADER.AddressOfEntryPoint
        need(self.entry == self.sym['FxDriverEntry']|1,'PE entry does not match map')
        self.cbs = {}
        self.results = []
        self.events = []
        self.enum = utf('ACPI\0')
        self.ids = utf('ACPI\\VEN_MOCH&DEV_0016\0'+ID+'\0\0')
        self.fail = {}
        self.force_len = None
        self.bind = None
        self.completed = []
        self.counts = {RAW:4,TRANS:4}
        self.null = set()
        self.context_type = None
        self.data = []
        self.hit_stop = False
        self.pending_exception = None
        self.steps = 0
        u.hook_add(uc.UC_HOOK_CODE,self.code)
        buf = utf('\\Registry\\Machine\\System\\ControlSet001\\Services\\MochaGpuGate')
        u.mem_write(PATH,struct.pack('<HHI',len(buf),len(buf)+2,PATH+0x100))
        u.mem_write(PATH+0x100,buf+b'\0\0')

    def put(self, addr, val):
        self.u.mem_write(addr,struct.pack('<I',val))

    def word(self, addr):
        return struct.unpack('<I',self.u.mem_read(addr,4))[0]

    def stub(self, name):
        addr = STUB+4*len(self.stubs)
        self.stubs[addr] = name
        self.u.mem_write(addr,b'\x70\x47')  # bx lr (return from modeled DDI)
        return addr | 1

    def arg(self,i):
        return self.u.reg_read(ARGS[i]) if i < 4 else self.word(self.u.reg_read(reg.UC_ARM_REG_SP)+(i-4)*4)

    def field(self,addr,t,n):
        return self.word(addr+self.a[t+'.'+n])

    def cb(self,addr,t,field,name):
        target = self.field(addr,t,field)
        need(target == self.sym[name]|1,(field,hex(target),name))
        self.cbs[name] = target

    def code(self,u,pc,size,_):
        try:
            if pc == STOP:
                self.hit_stop = True
                u.emu_stop()
                return
            if pc in self.stubs:
                name = self.stubs[pc]
                self.calls[name] += 1
                u.reg_write(ARGS[0],self.ddi(name))
                return
            need(self.base <= pc < self.base+self.size,('unexpected execution',hex(pc)))
            self.instructions += 1
            if pc in self.byaddr: self.executed[self.byaddr[pc]] += 1
        except Exception as exc:
            self.pending_exception = exc
            u.emu_stop()

    def ddi(self,name):
        a = self.arg
        if name == 'RtlCopyUnicodeString':
            dest,source = a(0),a(1)
            length = min(struct.unpack('<H',self.u.mem_read(dest+2,2))[0],struct.unpack('<H',self.u.mem_read(source,2))[0])
            self.u.mem_write(dest,struct.pack('<H',length))
            self.u.mem_write(self.word(dest+4),bytes(self.u.mem_read(self.word(source+4),length)))
            return OK
        if name == 'WdfVersionBind':
            b = a(2)
            size,_,major,minor,build,count,pp,_ = struct.unpack('<8I',self.u.mem_read(b,32))
            need((size,major,minor,build,count,pp,a(0),a(3)) == (32,1,21,0,448,self.sym['WdfFunctions_01021'],DRIVER,self.sym['WdfDriverGlobals']), 'bind version/table mismatch')
            self.bind = [major,minor,build,count]
            if name in self.fail: return self.fail[name]
            self.put(pp,TABLE)
            self.put(a(3),GLOBALS)
            return OK
        need(a(0)==GLOBALS,('invalid WDF globals',name,hex(a(0))))
        if name in self.fail: return self.fail[name]
        if name == 'WdfDriverCreate':
            self.cb(a(4),'WDF_DRIVER_CONFIG','EvtDriverDeviceAdd','GateAdd')
        elif name == 'WdfFdoInitQueryProperty':
            need(a(1)==INIT,'non-PnP init')
            prop = a(2)
            data = {self.a['DevicePropertyHardwareID']:self.ids,self.a['DevicePropertyEnumeratorName']:self.enum}[prop]
            self.put(a(5), self.force_len if self.force_len is not None and prop==self.a['DevicePropertyHardwareID'] else len(data))
            if len(data)>a(3): return SMALL
            self.u.mem_write(a(4),data)
        elif name == 'WdfDeviceInitSetPnpPowerEventCallbacks':
            p = a(2)
            need(self.word(p)==self.a['sizeof.WDF_PNPPOWER_EVENT_CALLBACKS'],'callback size')
            for f,n in PNP.items(): self.cb(p,'WDF_PNPPOWER_EVENT_CALLBACKS',f,n)
        elif name == 'WdfDeviceInitSetPowerPolicyOwnership':
            need(a(1)==INIT and a(2)==0,'unexpected power ownership')
        elif name == 'WdfDeviceInitSetCharacteristics':
            need((a(1), a(2), a(3))==(INIT,0x100,1),'secure open missing')
        elif name == 'WdfDeviceInitSetFileObjectConfig':
            self.cb(a(2),'WDF_FILEOBJECT_CONFIG','EvtDeviceFileCreate','GateOpen')
            need(self.field(a(2),'WDF_FILEOBJECT_CONFIG','AutoForwardCleanupClose')==self.a['WdfFalse'],'forwarded file operation')
        elif name == 'WdfDeviceCreate':
            need(self.word(a(1))==INIT,'init pointer')
            self.put(a(1),0)
            self.put(a(3),DEV)
            self.cb(a(2),'WDF_OBJECT_ATTRIBUTES','EvtCleanupCallback','GateCleanup')
            self.context_type = self.field(a(2),'WDF_OBJECT_ATTRIBUTES','ContextTypeInfo')
            need(self.context_type == self.sym['_WDF_GATE_CONTEXT_TYPE_INFO'] and self.field(self.context_type,'WDF_OBJECT_CONTEXT_TYPE_INFO','ContextSize')==4,'context unexpectedly holds more than a phase')
            self.put(CONTEXT,IDLE)
        elif name == 'WdfIoQueueCreate':
            self.cb(a(2),'WDF_IO_QUEUE_CONFIG','EvtIoDefault','GateReject')
            need(a(1)==DEV and a(4)==0 and self.field(a(2),'WDF_IO_QUEUE_CONFIG','PowerManaged')==self.a['WdfFalse'],'queue policy')
            need(bytes(self.u.mem_read(a(2)+self.a['WDF_IO_QUEUE_CONFIG.DefaultQueue'],1)) == b'\x01','not a default queue')
        elif name == 'WdfObjectGetTypedContextWorker':
            need(a(1)==DEV and a(2)==self.context_type,'context owner/type')
            return CONTEXT
        elif name == 'WdfCmResourceListGetCount':
            return self.counts[a(1)]
        elif name == 'WdfCmResourceListGetDescriptor':
            h,i = a(1),a(2)
            need(i < self.counts[h],'out-of-bounds list access')
            if (h,i) in self.null: return 0
            return {RAW:RAW_BLOCK,TRANS:TRANS_BLOCK}[h]+32*i
        elif name == 'WdfRequestComplete':
            need(a(1)==REQUEST,'unexpected request')
            self.completed.append(a(2))
        else:
            raise RuntimeError('unmodeled DDI reached: '+name)
        return OK

    def call(self, address, *args):
        stack = STACK + 0xf000
        self.u.reg_write(reg.UC_ARM_REG_SP,stack)
        self.u.reg_write(reg.UC_ARM_REG_LR,STOP|1)
        for idx in range(4): self.u.reg_write(ARGS[idx],args[idx] if idx<len(args) else 0)
        self.hit_stop = False
        self.pending_exception = None
        try:
            self.u.emu_start(address,0,count=100000)
        except uc.UcError as exc:
            raise RuntimeError(('execution failed',hex(self.u.reg_read(reg.UC_ARM_REG_PC)),exc)) from exc
        if self.pending_exception: raise self.pending_exception
        need(self.hit_stop,('did not return',hex(address)))
        need(self.u.reg_read(reg.UC_ARM_REG_SP)==stack,'unbalanced stack')
        self.steps += 1
        return self.u.reg_read(ARGS[0])

    def case(self,label,func,args,want,phase=None):
        with_addr = self.entry if func=='FxDriverEntry' else self.cbs[func]
        result = self.call(with_addr,*args)
        actual_phase = self.word(CONTEXT)
        if want is not None: need(result==want,(label,func,hex(result),hex(want)))
        if phase is not None: need(actual_phase==phase,(label,'phase',actual_phase,phase))
        self.results.append({'case':label,'entry':func,'status':hex(result) if want is not None else 'void','phase':actual_phase})

    def lists(self,raw,trans):
        self.null.clear()
        for handle,base,seq in [(RAW,RAW_BLOCK,raw),(TRANS,TRANS_BLOCK,trans)]:
            self.counts[handle]=len(seq)
            for i,item in enumerate(seq):
                d = base+32*i
                self.u.mem_write(d,b'\0'*self.a['sizeof.CM_PARTIAL_RESOURCE_DESCRIPTOR'])
                if item is None:
                    self.null.add((handle,i))
                    continue
                # Offsets, not host native alignment, come from the compiled ARM COFF probe.
                t='CM_PARTIAL_RESOURCE_DESCRIPTOR.'
                self.u.mem_write(d+self.a[t+'Type'],bytes([item['type']]))
                self.u.mem_write(d+self.a[t+'ShareDisposition'],bytes([item['share']]))
                self.u.mem_write(d+self.a[t+'Flags'],struct.pack('<H',item['flags']))
                if 'base' in item:
                    self.u.mem_write(d+self.a[t+'u.Memory.Start'],struct.pack('<Q',item['base']))
                    self.put(d+self.a[t+'u.Memory.Length'],item['length'])
                else:
                    for p in ['Level','Vector','Affinity']:
                        self.put(d+self.a[t+'u.Interrupt.'+p],item[p.lower()])


def vectors():
    def bar(base): return dict(type=3,share=1,flags=0,base=base,length=0x1000000)
    def irq(vec,level,mask): return dict(type=2,share=1,flags=0,vector=vec,level=level,affinity=mask)
    # Deliberately different raw GSI vs synthetic HAL vector; neither is read from silicon.
    return [bar(0x57000000),bar(0x58000000),irq(189,189,0),irq(190,190,0)], [bar(0x57000000),bar(0x58000000),irq(0x54,5,1),irq(0x58,5,2)]


def run(package):
    model = Machine(package)
    s = model.case
    model.fail['WdfVersionBind']=NOMEM
    s('loader declines binding','FxDriverEntry',(DRIVER,PATH),NOMEM)
    model.fail.clear()
    s('actual PE entry binds 1.21 and registers DeviceAdd','FxDriverEntry',(DRIVER,PATH),OK)
    default_ids,default_enum=model.ids,model.enum
    for label,e,ids,code in [
        ('ROOT enumerator cannot substitute',utf('ROOT\0'),default_ids,WRONG_ID),
        ('enumerator must terminate',utf('ACPIX'),default_ids,WRONG_ID),
        ('hardware ID, not compatible ID',default_enum,utf('ACPI\\PNP0A08\0\0'),WRONG_ID),
        ('existing audio ID',default_enum,utf('ACPI\\MOCH0002\0\0'),WRONG_ID),
        ('PNP ID prefix not enough',default_enum,utf(ID+'0\0\0'),WRONG_ID),
        ('trailing bytes after MULTI_SZ terminator',default_enum,utf(ID+'\0\0X'),WRONG_ID),
        ('missing double NUL',default_enum,utf(ID+'\0'),WRONG_ID),
        ('unterminated ID',default_enum,utf(ID),WRONG_ID),
        ('odd UTF-16 length',default_enum,utf(ID+'\0\0')+b'x',WRONG_ID),
        ('oversized MULTI_SZ',default_enum,utf('x'*257+'\0\0'),SMALL),
        ('empty hardware list',default_enum,utf('\0\0'),WRONG_ID)]:
        model.enum,model.ids=e,ids
        before=model.calls['WdfDeviceCreate']
        s(label,'GateAdd',(DRIVER,INIT),code)
        need(before==model.calls['WdfDeviceCreate'],'FDO created for wrong identity')
    model.enum,model.ids=default_enum,default_ids
    model.force_len=514
    s('lying success length rejected','GateAdd',(DRIVER,INIT),WRONG_ID)
    model.force_len=None
    for name in ['WdfFdoInitQueryProperty','WdfDeviceCreate','WdfIoQueueCreate']:
        model.fail[name]=NOMEM
        s('propagate '+name+' failure','GateAdd',(DRIVER,INIT),NOMEM)
        model.fail.clear()
        if name=='WdfIoQueueCreate': s('framework cleanup after add failure','GateCleanup',(DEV,),None,REMOVED)
    model.enum,model.ids=utf('acpi\0'),utf('acpi\\ven_moch&dev_0016\0'+ID.lower()+'\0\0')
    s('exact ACPI hardware ID creates FDO','GateAdd',(DRIVER,INIT),OK,IDLE)
    def prep(label,raw,trans,status,phase=IDLE,args=(DEV,RAW,TRANS)):
        model.lists(raw,trans)
        s(label,'GatePrepare',args,status,phase)
    r,t=vectors()
    for name,rr,tt,args in [('null raw',r,t,(DEV,0,TRANS)),('null translated',r,t,(DEV,RAW,0)),
                             ('missing raw descriptor',r[:-1],t,(DEV,RAW,TRANS)),('missing translated descriptor',r,t[:-1],(DEV,RAW,TRANS)),
                             ('extra ASIM resource',r+[dict(r[0],base=0x538f0000,length=4096)],t+[dict(t[0],base=0x538f0000,length=4096)],(DEV,RAW,TRANS)),
                             ('empty lists',[],[],(DEV,RAW,TRANS)),('null raw entry',r[:2]+[None]+r[3:],t,(DEV,RAW,TRANS)),
                             ('null translated entry',r,t[:1]+[None]+t[2:],(DEV,RAW,TRANS))]:
        prep(name,rr,tt,CONFIG,args=args)
    for side in ('raw','translated'):
        def mut(label,i,**fields):
            a,b=deepcopy(r),deepcopy(t)
            (a if side=='raw' else b)[i].update(fields)
            prep(side+': '+label,a,b,CONFIG)
        for name,addr in [('DC',0x54200000),('BAR shifted',0x57001000),('ASIM',0x538f0000),('64-bit alias',0x157000000)]:
            mut(name,0,base=addr)
        for name,length in [('short',0xffffff),('long',0x1000001),('zero',0),('overflow length',0xffffffff)]:
            mut(name+' aperture',0,length=length)
        mut('wrong resource class',0,type=1)
        mut('memory shared',0,share=3)
        mut('cache/prefetch flags',0,flags=4)
        mut('IRQ shared',2,share=3)
        mut('IRQ edge',2,flags=1)
        mut('IRQ MSI',2,flags=2)
        mut('IRQ extra/wake flag',2,flags=32)
    for label,rr,tt in [('duplicate paired BAR', [r[0],r[0],*r[2:]], [t[0],t[0],*t[2:]]),
            ('unpaired swap of translated BARs',r,[t[1],t[0],*t[2:]]),
            ('unpaired memory/IRQ',r,[t[2],t[1],t[0],t[3]]),
            ('unknown raw GSI',r[:2]+[dict(r[2],level=187,vector=187),r[3]],t),
            ('SPI number is not GSI',r[:2]+[dict(r[2],level=157,vector=157),r[3]],t),
            ('conflicting raw level/vector',r[:2]+[dict(r[2],level=190),r[3]],t),
            ('duplicate raw GSI',r[:3]+[r[2]],t),
            ('duplicate translated vector',r,t[:3]+[t[2]])]:
        prep(label,rr,tt,CONFIG)
    for name,fields in [('no targets',dict(affinity=0)),('not DIRQL',dict(level=2)),('above DIRQL',dict(level=15)),
                        ('zero vector',dict(vector=0)),('message token',dict(vector=0xfffffffe)),('all-ones vector',dict(vector=0xffffffff))]:
        prep('translated IRQ '+name,r,t[:2]+[dict(t[2],**fields),t[3]],CONFIG)
    s('release after failed prepare','GateRelease',(DEV,TRANS),OK,IDLE)
    s('D0 before successful prepare','GateEnter',(DEV,0),INVALID,IDLE)
    for order in itertools.permutations(range(4)):
        prep('paired permutation '+''.join(map(str,order)),[r[i] for i in order],[t[i] for i in order],OK,PREPARED)
        s('release paired permutation','GateRelease',(DEV,TRANS),OK,IDLE)
    prep('start: unspecified raw IRQ levels accepted',r[:2]+[dict(q,level=0) for q in r[2:]],t,OK,PREPARED)
    s('duplicate prepare cannot start twice','GatePrepare',(DEV,RAW,TRANS),INVALID,PREPARED)
    s('enter D0 (software phase only)','GateEnter',(DEV,0),OK,D0)
    s('duplicate D0 entry','GateEnter',(DEV,0),INVALID,D0)
    for cb in ('GateQueryStop','GateQueryRemove'):
        s('query accepted; cancellation leaves state unchanged',cb,(DEV,),OK,D0)
    s('secure open denied','GateOpen',(DEV,REQUEST,0),None,D0)
    s('default read/write/control request denied','GateReject',(0,REQUEST),None,D0)
    need(model.completed==[DENY,UNSUPPORTED],model.completed)
    s('release while D0 rejected','GateRelease',(DEV,TRANS),INVALID,D0)
    s('D0 exit for idle','GateExit',(DEV,3),OK,PREPARED)
    s('return to D0 after idle','GateEnter',(DEV,3),OK,D0)
    s('D0 exit for stop','GateExit',(DEV,4),OK,PREPARED)
    s('normal stop releases','GateRelease',(DEV,TRANS),OK,IDLE)
    prep('restart after stop',r,t,OK,PREPARED)
    s('restart D0','GateEnter',(DEV,0),OK,D0)
    s('surprise remove','GateSurprise',(DEV,),None,REMOVED)
    s('D0 exit after surprise','GateExit',(DEV,4),OK,REMOVED)
    s('release after surprise','GateRelease',(DEV,TRANS),OK,REMOVED)
    s('D0 after surprise denied','GateEnter',(DEV,0),GONE,REMOVED)
    s('prepare after surprise denied','GatePrepare',(DEV,RAW,TRANS),GONE,REMOVED)
    s('surprise path cleanup','GateCleanup',(DEV,),None,REMOVED)
    s('another correctly identified FDO','GateAdd',(DRIVER,INIT),OK,IDLE)
    prep('regular remove setup',r,t,OK,PREPARED)
    s('normal removal D0','GateEnter',(DEV,0),OK,D0)
    s('normal query remove','GateQueryRemove',(DEV,),OK,D0)
    s('normal removal leave D0','GateExit',(DEV,4),OK,PREPARED)
    s('normal removal release','GateRelease',(DEV,TRANS),OK,IDLE)
    s('normal removal cleanup','GateCleanup',(DEV,),None,REMOVED)
    s('released FDO cannot prepare','GatePrepare',(DEV,RAW,TRANS),GONE,REMOVED)
    return {'sys_sha256':sha(package/'MochaGpuGate.sys'),'map_sha256':sha(package/'MochaGpuGate.map'),
            'abi_sha256':sha(package/'arm-layout.json'),'replay_sha256':sha(Path(__file__)),'unicorn':uc.__version__,
            'executed':'final candidate Thumb instructions from FxDriverEntry and its registered callbacks',
            'modeled':'loader cookie/IAT, KMDF binding, WDF properties/context/resource lists, callback order and request completion; not Windows PnP/ACPI.sys/HAL',
            'binding_version_and_slots':model.bind,'scenarios':len(model.results),'driver_instructions':model.instructions,
            'executed_entries':dict(model.executed),'boundary_calls':dict(model.calls),'outcomes':model.results,
            'mapped_hardware_regions':0,'actual_windows_boot':False,'real_device_access':False,'installed':False,'wddm':False}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--package',type=Path,required=True)
    parser.add_argument('--report',type=Path,required=True,help='new JSON path, not an existing report')
    args=parser.parse_args()
    report=run(args.package)
    with args.report.open('x') as f: json.dump(report,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS',report['scenarios'],'cases;',report['driver_instructions'],'final-image Thumb instructions;',report['sys_sha256'])
