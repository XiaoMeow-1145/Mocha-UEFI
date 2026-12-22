"""DXGI/D3D11 contract model for the final PE. Does not load Windows DLLs here.

Methods are numbered from the Windows COM interfaces, not from a test build of
MochaCompute. The model checks calls/ABI and produces a scissored in-memory
readback. Shader compilation and GPU execution are not claimed by this test.
"""
import re
import struct
from uuid import UUID

E_FAIL = 0x80004005
NOT_FOUND = 0x887a0002
REMOVED = 0x887a0005
FACTORY = UUID('770aae78-f26f-4dba-a829-253c83d1b387').bytes_le
DXDEV = UUID('54ec77fa-1377-44e6-8c32-88fd5f44c84c').bytes_le
MODULES = {'dxgi.dll':('CreateDXGIFactory1', 1), 'd3d11.dll':('D3D11CreateDevice', 2),
           'd3dcompiler_47.dll':('D3DCompile', 3)}


class Graphics:
    def __init__(self, m, label, check):
        self.m=m; self.label=label; self.check=check
        self.events=[]; self.loaded={}; self.loads=[]; self.refs={}; self.obj={}; self.table={}
        self.blobs={}; self.shader={}; self.state={}; self.surfaces={}; self.colors=[]
        self.draws=0; self.mapped=False; self.logged_local=False
        adapters=[(0x1414,2),(0x10de,0),(0x10de,1)]
        if label=='no-adapters': adapters=[]
        if label=='remote-software-only': adapters=[(0x10de,1),(0x10de,2),(0x1414,0)]
        if label=='two-local-nvidia': adapters=[(0x10de,0),(0x10de,0)]
        self.adapters=adapters
        for key, n in [('factory',15),('dev',40),('ctx',111),('dxdev',8),('actual',9),
                       ('target',3),('staging',3),('view',3),('raster',3),('vs',3),('ps',3),('vsb',5),('psb',5)]:
            self.create(key,n)
        for i in range(len(adapters)):
            key=f'adapter{i}'; self.create(key,11)
            self.bind(key,10,1,lambda p,i=i: self.desc(i,p,False))
        self.bind('factory',12,2,self.enum)
        self.bind('dev',0,2,self.query); self.bind('dxdev',7,1,lambda p:self.give('actual',p))
        self.bind('actual',8,1,lambda p:self.desc(self.selected,p,True))
        self.bind('dev',12,4,lambda *a:self.make_shader('vs',*a)); self.bind('dev',15,4,lambda *a:self.make_shader('ps',*a))
        self.bind('dev',5,3,self.texture); self.bind('dev',9,3,self.view); self.bind('dev',22,2,self.raster)
        self.bind('ctx',33,3,self.targets); self.bind('ctx',50,2,self.clear); self.bind('ctx',43,1,self.set_raster)
        self.bind('ctx',44,2,self.viewport); self.bind('ctx',45,2,self.scissor); self.bind('ctx',24,1,self.topology)
        self.bind('ctx',11,3,lambda *a:self.set_shader('vs',*a)); self.bind('ctx',9,3,lambda *a:self.set_shader('ps',*a))
        self.bind('ctx',13,2,self.draw); self.bind('ctx',47,2,self.copy); self.bind('ctx',14,5,self.map)
        self.bind('ctx',15,2,self.unmap); self.bind('dev',39,0,self.removed); self.bind('ctx',110,0,self.clear_state)
        for k in ('vsb','psb'):
            self.bind(k,3,0,lambda k=k:self.blobs[k][0]); self.bind(k,4,0,lambda k=k:self.blobs[k][1])
        for name, argc, fn in [('LoadLibraryExW',3,self.load),('FreeLibrary',1,self.free),('GetProcAddress',2,self.getproc),
                               ('CreateDXGIFactory1',2,self.factory),('D3D11CreateDevice',10,self.device),('D3DCompile',11,self.compile)]:
            m.api(name,argc,fn)

    def expect(self, cond, message): self.check(cond,self.label+': '+message)

    def create(self, key, slots):
        table=self.m.alloc(slots*4); ptr=self.m.alloc(4,struct.pack('<I',table))
        self.table[key]=table; self.obj[key]=ptr; self.refs[key]=0
        self.bind(key,1,0,lambda:self.addref(key)); self.bind(key,2,0,lambda:self.release(key))

    def bind(self, key, slot, argc, fn):
        def method(this,*args):
            self.expect(this==self.obj[key] and self.refs[key]>0,'wrong object or released interface: '+key)
            return fn(*args)
        stub=self.m.api(f'{key}::{slot}',argc+1,method); self.m.setword(self.table[key]+4*slot,stub)

    def give(self,key,p):
        self.expect(p!=0,'null out interface'); self.m.setword(p,self.obj[key]); self.addref(key); return 0

    def addref(self,key): self.refs[key]+=1; return self.refs[key]
    def release(self,key): self.refs[key]-=1; return self.refs[key]

    def load(self,path,file,flags):
        name=self.m.string(path,True)
        self.expect((file,flags)==(0,0x800) and name in MODULES,'DLL was not an expected System32-only load: '+name)
        self.loads.append(name)
        if self.label=='no-dxgi' and name=='dxgi.dll': return 0
        if self.label=='no-compiler' and name=='d3dcompiler_47.dll': return 0
        h=MODULES[name][1]; self.expect(h not in self.loaded,'duplicate load'); self.loaded[h]=name; return h

    def free(self,h):
        self.expect(h in self.loaded,'FreeLibrary of inactive module'); del self.loaded[h]; return 1

    def getproc(self,h,s):
        self.expect(h in self.loaded,'lookup on invalid module'); fn=self.m.string(s)
        self.expect(fn==MODULES[self.loaded[h]][0],'lookup of unexpected export '+fn)
        if self.label=='no-device-export' and fn=='D3D11CreateDevice': return 0
        return self.m.address(fn)

    def factory(self,iid,p):
        self.expect(self.m.read(iid,16)==FACTORY,'factory GUID differs from IDXGIFactory1')
        if self.label=='factory-failure': return E_FAIL
        return self.give('factory',p)

    def enum(self,idx,p):
        if self.label=='enumerate-failure' and idx==1: return E_FAIL
        if idx==len(self.adapters): return NOT_FOUND
        self.expect(idx<len(self.adapters),'enumeration over limit'); return self.give(f'adapter{idx}',p)

    def desc(self,i,p,actual):
        if not actual and self.label=='description-failure' and i==1: return E_FAIL
        vendor,flags=self.adapters[i]; dev=0xc00+i; lo=0x12345600+i; hi=0x87654321
        if actual:
            self.events.append('actual_adapter_desc')
            if self.label=='mismatched-luid': hi^=0x20
            if self.label=='mismatched-device': dev^=4
            if self.label=='mismatched-vendor': vendor=0x1414
        raw=bytearray(292 if actual else 296)
        name=f'fixture {i}'
        if self.label=='inventory-private-text':
            name='test\r\nNODES=PRIVATE\t\x7f\u0085\u2028\u2029 end'
        text=name.encode('utf-16-le'); raw[:len(text)]=text
        struct.pack_into('<II',raw,256,vendor,dev); struct.pack_into('<II',raw,284,lo,hi)
        if not actual: struct.pack_into('<I',raw,292,flags)
        self.m.write(p,raw); return 0

    def device(self,adapter,driver,software,flags,levels,n,sdk,pdev,got,ctx):
        accepted=[i for i,(v,f) in enumerate(self.adapters) if v==0x10de and not f&3]
        self.expect(len(accepted)==1,'hardware path reached for ambiguous/no local adapter'); self.selected=accepted[0]
        self.expect(adapter==self.obj[f'adapter{self.selected}'] and (driver,software,flags,n,sdk)==(0,0,0,3,7),
                    'did not create on the selected adapter with UNKNOWN/no WARP')
        self.expect(struct.unpack('<3I',self.m.read(levels,12))==(0xb000,0xa100,0xa000),'feature level order')
        self.events.append('create_device')
        if self.label=='create-device-failure': return E_FAIL
        self.give('dev',pdev); self.give('ctx',ctx); self.m.setword(got,0xa100); return 0

    def query(self,iid,p):
        self.expect(self.m.read(iid,16)==DXDEV,'wrong IDXGIDevice IID'); return self.give('dxdev',p)

    def compile(self,src,n,file,defines,includes,entry,profile,f1,f2,pblob,perr):
        target=self.m.string(profile); k={'vs_4_0':'vs','ps_4_0':'ps'}.get(target)
        self.expect(k and (file,defines,includes,f1,f2,perr)==(0,0,0,0,0,0) and self.m.string(entry)=='main','compiler args')
        text=re.sub(r'\s+','',self.m.read(src,n).decode('ascii'))
        if k=='vs':
            self.expect(text=='float4main(uinti:SV_VertexID):SV_Position{returnfloat4(i==1?3:-1,i==2?-3:1,0,1);}',
                        'fixture does not model this vertex shader'); self.shader[k]=[(-1,1),(3,1),(-1,-3)]
        else:
            match=re.fullmatch(r'float4main\(\):SV_Target\{returnfloat4\(([01]),([01]),([01]),([01])\);\}',text)
            self.expect(match,'fixture does not model this pixel shader'); self.shader[k]=bytes(int(c)*255 for c in match.groups())
        self.events.append('compile_'+k)
        if self.label=='compile-failure' and k=='ps': return E_FAIL
        token=('fixture bytecode '+k).encode('ascii'); self.blobs[k+'b']=(self.m.alloc(len(token),token),len(token))
        return self.give(k+'b',pblob)

    def make_shader(self,k,code,n,link,p):
        self.expect((code,n)==self.blobs[k+'b'] and link==0,'shader creation from wrong blob'); return self.give(k,p)

    def texture(self,desc,data,out):
        layout=struct.unpack('<11I',self.m.read(desc,44)); w,h,mips,a,fmt,samples,q,usage,bind,access,misc=layout
        keep='target' if usage==0 else 'staging'
        self.expect((w,h,mips,a,fmt,samples,q,misc,data)==(4,4,1,1,28,1,0,0,0),'not a 4x4 R8G8B8A8_UNORM texture')
        self.expect((usage,bind,access) in [(0,32,0),(3,0,0x20000)] and keep not in self.surfaces,'wrong target/staging usage')
        self.surfaces[keep]=None; self.events.append('create_'+keep); return self.give(keep,out)

    def view(self,resource,desc,out):
        self.expect(resource==self.obj['target'] and not desc,'wrong render-target view'); return self.give('view',out)

    def raster(self,desc,out):
        self.expect(struct.unpack('<10I',self.m.read(desc,40))==(3,1,0,0,0,0,1,1,0,0),'wrong rasterizer/scissor state')
        return self.give('raster',out)

    def targets(self,count,views,depth):
        self.expect(not depth and ((count==1 and self.m.word(views)==self.obj['view']) or (count==0 and not views)),
                    'wrong OM render-target binding'); self.state['bound']=bool(count)

    def clear(self,view,rgba):
        floats=struct.unpack('<4f',self.m.read(rgba,16)); self.expect(view==self.obj['view'] and floats==(0,0,1,1),'clear is not blue')
        self.surfaces['target']=bytearray(bytes(round(f*255) for f in floats)*16); self.events.append('clear_blue')

    def set_raster(self,r): self.expect(r==self.obj['raster'],'unbound rasterizer'); self.state['raster']=True
    def viewport(self,n,p):
        viewport=struct.unpack('<6f',self.m.read(p,24)); self.expect(n==1 and viewport==(0,0,4,4,0,1),'wrong viewport')
        self.state['viewport']=viewport
    def scissor(self,n,p):
        rect=struct.unpack('<4i',self.m.read(p,16)); self.expect(n==1 and rect==(0,0,2,2),'wrong scissor rectangle')
        self.state['scissor']=rect
    def topology(self,mode): self.expect(mode==4,'not a triangle list'); self.state['triangle']=True
    def set_shader(self,k,ptr,classes,n):
        self.expect(ptr==self.obj[k] and (classes,n)==(0,0),'wrong shader binding'); self.state[k]=True

    def draw(self,count,first):
        self.expect((count,first)==(3,0) and all(self.state.get(k) for k in ('bound','raster','viewport','scissor','triangle','vs','ps')),
                    'invalid draw state')
        dest=self.surfaces['target']; self.expect(dest is not None,'draw without a color clear')
        self.draws+=1; self.events.append('draw_3_vertices')
        if self.label=='clear-only-readback': return
        # Map clip-space vertices to viewport, test pixel centers, then apply scissor.
        ox,oy,w,h,_,_=self.state['viewport']; l,t,r,b=self.state['scissor']
        v=[(ox+(x+1)*w/2,oy+(1-y)*h/2) for x,y in self.shader['vs']]
        for y in range(4):
            for x in range(4):
                edges=[(bx-ax)*(y+.5-ay)-(by-ay)*(x+.5-ax) for (ax,ay),(bx,by) in zip(v,v[1:]+v[:1])]
                if l<=x<r and t<=y<b and (min(edges)>=0 or max(edges)<=0):
                    offset=(y*4+x)*4; dest[offset:offset+4]=self.shader['ps']

    def copy(self,dst,src):
        self.expect(dst==self.obj['staging'] and src==self.obj['target'] and not self.state['bound'] and self.draws==1,
                    'CopyResource missing/wrong direction/bound resource'); self.surfaces['staging']=bytes(self.surfaces['target']); self.events.append('copy')

    def map(self,resource,sub,mode,flags,out):
        self.expect(resource==self.obj['staging'] and (sub,mode,flags)==(0,1,0) and not self.mapped,'not staging/read-only Map')
        self.events.append('map_read'); data=bytearray(self.surfaces['staging']); pitch=28
        if self.label=='map-failure': return E_FAIL
        if self.label=='corrupt-last-alpha': data[-1]^=1
        rows=b''.join(data[y*16:(y+1)*16]+b'\x67'*(pitch-16) for y in range(4))
        self.m.write(out,struct.pack('<III',self.m.alloc(len(rows),rows),pitch,pitch*4)); self.mapped=True; return 0

    def unmap(self,resource,sub):
        self.expect(resource==self.obj['staging'] and sub==0 and self.mapped,'spurious Unmap'); self.mapped=False; self.events.append('unmap')
    def removed(self):
        self.expect(self.events[-1:] == ['unmap'],'removed-reason query not after readback'); self.events.append('removed_reason')
        return REMOVED if self.label=='device-removed' else 0
    def clear_state(self): self.events.append('clear_state'); self.state.clear()


def scenarios(binary,machine,tile,check):
    cases=[('inventory',0,0,'dxgi.count=3 local_nvidia_count=1'),('no-dxgi',0,2,'dxgi.unavailable=1'),
           ('inventory-private-text',0,0,'dxgi.count=3 local_nvidia_count=1'),
           ('no-adapters',1,2,'draw.skipped=no_local_nvidia'),('remote-software-only',1,2,'draw.skipped=no_local_nvidia'),
           ('two-local-nvidia',1,2,'draw.skipped=ambiguous_nvidia_adapters'),('factory-failure',1,4,'dxgi.factory_hr='),
           ('enumerate-failure',1,4,'dxgi.enum_hr='),('description-failure',1,4,'dxgi.desc_hr='),
           ('no-compiler',1,2,'draw.failure=runtime '),('no-device-export',1,2,'draw.failure=runtime '),
           ('create-device-failure',1,4,'draw.failure=create_device '),('mismatched-luid',1,4,'draw.failure=adapter_mismatch '),
           ('mismatched-device',1,4,'draw.failure=adapter_mismatch '),('mismatched-vendor',1,4,'draw.failure=adapter_mismatch '),
           ('compile-failure',1,4,'draw.failure=compile_ps '),('map-failure',1,4,'draw.failure=map '),
           ('clear-only-readback',1,4,'draw.failure=pixel_mismatch '),('corrupt-last-alpha',1,4,'draw.failure=pixel_mismatch '),
           ('device-removed',1,4,'draw.failure=device_removed '),('hardware-contract-success',1,0,'draw.verified=local_nvidia_luid_and_16_pixels')]
    evidence={}
    for label,draw,want,marker in cases:
        m=machine(binary); g=Graphics(m,label,check); got=m.call('inspect_display',draw)
        g.expect(got==want and any(l.startswith(marker) for l in m.lines),f'rc={got}, lines={m.lines}')
        g.expect(not any(g.refs.values()) and not g.loaded and not g.mapped,'unbalanced COM refs, Map, or DLLs')
        if not g.events: g.expect(g.draws==0,'unexpected draw on skip')
        if label=='inventory-private-text':
            g.expect(m.lines.count('dxgi.description=test??NODES=PRIVATE????? end')==len(g.adapters),
                     'private display name split or corrupted a record')
            g.expect(all(len(line.splitlines())==1 for line in m.lines),'extra log record')
        if label in {'inventory','inventory-private-text','no-adapters','two-local-nvidia','remote-software-only','enumerate-failure','description-failure'}:
            g.expect(g.loads==['dxgi.dll'],'loaded D3D or compiler from read-only or ineligible path')
        ok=label=='hardware-contract-success'
        if ok:
            g.expect(g.events==['create_device','actual_adapter_desc','compile_vs','compile_ps','create_target','create_staging',
                                'clear_blue','draw_3_vertices','copy','map_read','unmap','removed_reason','clear_state'],
                     'incomplete or reordered D3D evidence')
            g.expect(g.surfaces['staging']==tile(16),'reference raster did not produce all 16 expected pixels')
        else: g.expect(not any('draw.verified' in l for l in m.lines),'false positive draw marker')
        evidence[label]=dict(rc=got,system32_loads=g.loads,draw_calls=g.draws,events=g.events,observed=next(l for l in m.lines if l.startswith(marker)))
    return evidence
