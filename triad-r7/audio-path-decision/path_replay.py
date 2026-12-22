"""Fixed two-filter playback topology. Only environment/COM inputs are supplied by the fixture."""
from collections import Counter
from uuid import UUID
from unicorn.arm_const import UC_ARM_REG_FPEXC

from evidence import (CONN, DATA, GUARD, IKS, IPART, LR, R0, R1, R2, R3, R7, SP, STOP,
                      TOP, TOPO, UNKNOWN, CoupledReplay, classify, eq, execute, guid, host, hx, put, words)

RAW, HANDLE, RESULT, SCRATCH, PRIVATE = [DATA+n for n in (0x2000,0x2300,0x2404,0x2424,0x2500)]
ALLOC = {b'GetProcessHeap',b'HeapAlloc',b'HeapFree'}
SYNC = {b'InitializeCriticalSection',b'EnterCriticalSection',b'LeaveCriticalSection',b'DeleteCriticalSection'}
SELECTED = ['Wave0','Wave.DAC','Wave1','Topology0','Topology1','Endpoint0']

class PathReplay(CoupledReplay):
    def __init__(self, mm, crt, dos, fmt, port, fields, scenario):
        super().__init__(mm,crt,dos,fmt,port)
        self.scenario, self.fields = scenario, fields
        self.obj, self.key, self.refs = {}, {}, Counter()
        self.tables, self.next_obj = {}, DATA+0x3000
        self.heap, self.locks = {}, {}
        self.next_heap = DATA+0x8000
        self.decisions, self.visits, self.connections, self.paths = [], [], [], []
        self.format_compares = 0
        self.ctor_alloc = []
        u = self.cpu
        self.cpu.cpr_write(15,0,1,0,2,0,False,0xf00000)  # CP10, CP11 for the stock CRT memcpy
        self.cpu.reg_write(UC_ARM_REG_FPEXC,0x40000000)
        # The inherited callback reads this exact copy (not a second supplied format).
        u.mem_write(host.FMT,bytes([0xa5])*len(fmt))
        u.mem_write(RAW,fmt)
        put(u,RESULT-4,GUARD,0xdeadbeef,GUARD)
        put(u,mm.imports[b'memcpy'],crt.exports[b'memcpy'])
        for name in sorted(ALLOC | SYNC):
            if name not in self.stubs.values():
                put(u,mm.imports[name],self.stub(name))
        # All Graph COM objects are modeled except native IConnector data getters,
        # the actual format object, and MMDevAPI's native output list.
        self.endpoint = self.object('Endpoint','device',{3:'activate-topology'})
        for name in ('Endpoint','Topology','Wave'):
            self.object(name,'topology',{3:'count-connectors',4:'connector',9:'signal-path'})
        self.links = {'Endpoint0':'Topology1','Topology1':'Endpoint0'}
        if scenario != 'no-bridge-peer': self.links.update(Topology0='Wave1',Wave1='Topology0')
        self.conn = {'Endpoint':['Endpoint0'],'Topology':['Topology0','Topology1'],
                     'Wave':['Wave1'] if scenario == 'no-host' else ['Wave0','Wave1']}
        self.segments = {'Topology':['Topology0','Topology1'],'Wave':['Wave0','Wave.DAC','Wave1']}
        self.pinvals = {}
        for name in ('Endpoint0','Topology1','Topology0','Wave1','Wave0','Wave.DAC'):
            self.object(name,'part',{4:'local-id',7:'subtype',12:'topology',13:'activate-format'})
            if name == 'Wave.DAC': continue
            c = self.object(name,'conn',{3:mm.base+0x1ba11,4:mm.base+0x1b9e1,7:'connected',8:'peer'})
            if name == 'Endpoint0': flow,kind = 0,4   # synthetic render endpoint; getter not decisive here
            else:
                f,idx = name[:-1],int(name[-1])
                pin = fields[f]['pins'][idx]
                flow,kind = classify(mm,crt,pin,name in self.links,scenario=='non-software-host' and name=='Wave0')
            self.pinvals[name] = [flow,kind]
            put(u,c+0x88,flow,kind)
        for name in self.segments: self.object(name,'list',{3:'count-parts',4:'part'})
        put(u,PRIVATE,mm.base+0x1244)
        put(u,PRIVATE+8,self.endpoint)
        put(u,host.PART+0x20,1)  # one owner for the stock IKsFormatSupport object

    def stub(self, name):
        p = STOP+8*(1+len(self.stubs))
        self.cpu.mem_write(p,bytes((0x70,0x47)))  # external call returns to original Thumb caller
        self.stubs[p] = name
        return p|1

    def object(self,name,iface,methods):
        u = self.cpu
        if iface not in self.tables:
            table = self.next_obj
            self.next_obj += 0x80
            self.tables[iface] = table
            for slot,op in ({0:'query',1:'addref',2:'release'} | methods).items():
                entry = op if isinstance(op,int) else self.stub((iface,op))
                put(u,table+slot*4,entry)
        addr = self.next_obj
        self.next_obj += 0x100
        eq(self.next_obj <= DATA+0x8000,True,'separate object arena')
        put(u,addr,self.tables[iface])
        self.obj[name,iface] = addr
        self.key[addr] = (name,iface)
        # Each modeled identity has one independent fixture owner.
        self.refs[name,iface if iface not in ('conn','part') else 'pin'] = 1
        return addr

    def ref(self,addr,change):
        name,typ = self.key[addr]
        key = name,typ if typ not in ('conn','part') else 'pin'
        self.refs[key] += change
        eq(self.refs[key]>=1,True,'modeled reference balance '+str(key))
        return self.refs[key]

    def give(self,out,name,iface):
        addr = self.obj[name,iface]
        self.ref(addr,1)
        put(self.cpu,out,addr)

    def callback(self, op):
        u = self.cpu
        a,b,c,d = [u.reg_read(r) for r in (R0,R1,R2,R3)]
        if isinstance(op,tuple):
            typ,method = op
            name,actual = self.key[a]
            eq(typ,actual,'vtable and This')
            val = 0
            if method == 'addref': val = self.ref(a,1)
            elif method == 'release': val = self.ref(a,-1)
            elif method == 'query':
                iid = guid(u.mem_read(b,16))
                if iid == IPART: target = 'part'
                elif iid == CONN: target = 'conn'
                elif iid == UNKNOWN: target = 'part' if typ in ('part','conn') else typ
                else: raise AssertionError('unmodeled QI '+iid)
                self.give(c,name,target)
            elif method == 'activate-topology':
                eq((guid(u.mem_read(b,16)),c,d),(TOPO,0x17,0),'IMMDevice::Activate')
                self.give(words(u,u.reg_read(SP))[0],'Endpoint','topology')
            elif method == 'count-connectors':
                put(u,b,len(self.conn[name]))
                self.visits.append([name,len(self.conn[name])])
            elif method == 'connector': self.give(c,self.conn[name][b],'conn')
            elif method == 'topology':
                self.give(b,'Wave' if name.startswith('Wave') else 'Topology' if name.startswith('Topology') else 'Endpoint','topology')
            elif method == 'connected':
                present = name in self.links
                put(u,b,int(present))
                self.connections.append([name,'IsConnected',present])
            elif method == 'peer':
                peer = self.links[name]  # only a connected public peer may be requested here
                self.give(b,peer,'conn')
                self.connections.append([name,'GetConnectedTo',peer])
            elif method == 'subtype':
                pin = self.fields[name[:-1]]['pins'][int(name[-1])]
                u.mem_write(b,UUID(pin['category']).bytes_le)
            elif method == 'signal-path':
                seq = self.segments[name]
                eq((self.key[b],self.key[c],d),((seq[-1],'part'),(seq[0],'part'),0),'render path from/to/BOOL')
                self.give(words(u,u.reg_read(SP))[0],name,'list')
                self.paths.append([name,self.key[b][0],self.key[c][0],list(seq)])
            elif method == 'count-parts': put(u,b,len(self.segments[name]))
            elif method == 'part': self.give(c,self.segments[name][b],'part')
            elif method == 'activate-format':
                eq((name,b,guid(u.mem_read(c,16))),('Wave0',1,IKS),'IPart::Activate arguments')
                eq(words(u,host.PART+0x20),(1,),'format object initial reference')
                put(u,host.PART+0x20,2)
                put(u,d,host.PART+0x14)  # stock vtable including real method + Release
            elif method == 'local-id':
                eq(name,'Wave0','local ID queried for selected part zero')
                put(u,b,self.fields['Wave']['pins'][0]['id'])
            else: raise AssertionError(op)
            u.reg_write(R0,val)
        elif op in ALLOC:
            if op == b'GetProcessHeap': u.reg_write(R0,HANDLE)
            elif op == b'HeapAlloc':
                eq((a,b),(HANDLE,0),'process heap request')
                if len(self.ctor_alloc) < 2:
                    n = len(self.ctor_alloc)
                    eq(c,(12,len(self.fmt))[n],'predicate object then format copy allocations')
                    ptr = (host.OUT-8,host.FMT)[n]
                    self.ctor_alloc.append(ptr)
                else:
                    eq(c in (12,44),True,'normal list or node allocation')
                    ptr = self.next_heap
                    self.next_heap += (c+15)&~15
                eq(ptr not in self.heap and self.next_heap <= DATA+0xe000,True,'distinct allocation')
                self.heap[ptr] = c
                u.mem_write(ptr,bytes([0xa5])*c)
                u.reg_write(R0,ptr)
            else:
                eq((a,b),(HANDLE,0),'process heap free')
                self.heap.pop(c)
                u.reg_write(R0,1)
        elif op in SYNC and a != host.KS+0x7c:
            if op == b'InitializeCriticalSection':
                eq(a in self.locks,False,'create list lock')
                self.locks[a] = 0
            elif op == b'DeleteCriticalSection': eq(self.locks.pop(a),0,'destroy unlocked list')
            else:
                self.locks[a] += 1 if op == b'EnterCriticalSection' else -1
                eq(self.locks[a]>=0,True,'balanced list lock')
        else: super().callback(op)  # CoupledReplay submits this actual pin proposal to the matched field miniport

    def trace(self,u,address,size,user):
        super().trace(u,address,size,user)
        rva = address-self.mm.base
        if rva == 0x10564:
            obj,part = u.reg_read(R0),u.reg_read(R1)
            eq(words(u,obj,3),(self.mm.base+0x1294,host.FMT,0),'normal predicate layout on entry')
            self.decisions.append(dict(part=self.key[part][0],initial_bool=0))
        elif rva == 0x105be:
            self.decisions[-1]['connector_type'] = words(u,u.reg_read(R7)+8)[0]
        elif rva == 0x22860:
            self.format_compare_start = self.compares
            eq([u.reg_read(r) for r in (R0,R1,R2,R3)],[host.PART+0x14,host.FMT,len(self.fmt),host.OUT],
               'one contiguous stock route->predicate->IsFormatSupported ABI')
            eq(bytes(u.mem_read(host.FMT,len(self.fmt))),self.fmt,'real constructor copied caller bytes')
        elif rva == 0x10612:
            self.format_compares = self.compares-self.format_compare_start
            self.decisions[-1].update(format_hresult=hx(u.reg_read(R0)),format_bool=words(u,host.OUT)[0])
        elif rva == 0x121f2: self.decisions[-1]['predicate_hresult'] = hx(u.reg_read(R0))
        elif rva == 0x12202:
            result = u.reg_read(R0)
            eq(result,words(u,host.OUT)[0],'actual predicate getter result before branch')
            self.decisions[-1]['consumer_bool'] = result
        elif rva in (0x12208,0x127f8):
            self.decisions[-1]['branch_rva'] = hex(rva)

    def invoke(self,entry,*args):
        u = self.cpu
        u.reg_write(SP,TOP)
        u.reg_write(LR,STOP|1)
        for reg,n in zip((R0,R1,R2,R3),args): u.reg_write(reg,n)
        if len(args)>4: put(u,TOP,*args[4:])
        execute(u,entry)
        eq(u.reg_read(SP),TOP,'ARM32 returned stack')
        return u.reg_read(R0)

    def com(self,obj,slot,*args):
        u = self.cpu
        return self.invoke(words(u,words(u,obj)[0]+4*slot)[0],obj,*args)

    def run_path(self):
        u = self.cpu
        hr = self.com(PRIVATE,3,RAW,len(self.fmt),0,RESULT)
        lo,ptr,hi = words(u,RESULT-4,3)
        eq((lo,hi),(GUARD,GUARD),'returned IPartsList pointer width')
        returned = []
        if ptr:
            eq(words(u,ptr),(self.mm.base+0x152c,),'stock output list vtable')
            eq(self.com(ptr,3,SCRATCH),0,'native returned IPartsList::GetCount')
            count = words(u,SCRATCH)[0]
            eq(count,len(SELECTED),'complete collected route count')
            for i in range(count):
                eq(self.com(ptr,4,i,SCRATCH),0,'native returned IPartsList::GetPart')
                part = words(u,SCRATCH)[0]
                name,iface = self.key[part]
                eq(iface,'part','output object type')
                returned.append(name)
                self.ref(part,-1)
            eq(self.com(ptr,2),0,'release actual result list')
        eq((self.heap,self.locks,all(n==1 for n in self.refs.values()),words(u,host.PART+0x20)),
           ({},{},True,(1,)),'all modeled ownership restored')
        eq((self.locked,self.allocation,self.pending_error),(False,0,None),'format method cleanup')
        return dict(hresult=hx(hr),non_null=bool(ptr),parts=returned,
                    topology_visits=self.visits,signal_paths=self.paths,connection_calls=self.connections,
                    predicates=self.decisions,field_callbacks=self.calls,io=self.events,
                    proposal_hresults=[hx(x) for x in self.proposal_hr],
                    io_hresults=[hx(x) for x in self.io_hr],
                    range_memcmp_calls=self.format_compares, total_memcmp_calls=self.compares,
                    declared_range_matches=[list(x) for x in self.range_results],
                    visits={hex(a):self.pcs[a] for a in (0x148d0,0x14930,0x11b34,0x12cda,0x106b0,
                            0x10564,0x22860,0x229f8,0x256b0,0x12208,0x127f8,0x1e680,0x1e760,0x1e7c0)})
