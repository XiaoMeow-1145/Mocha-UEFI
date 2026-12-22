"""DeviceTopology inputs for a fixed one-speaker graph; not a live COM server."""
from collections import Counter
import inspect
import re
import struct
from uuid import UUID

from platform_fixture import BOARD, HERE, INSTANCE, Platform, ROOT, check, digest, eq

SDK=ROOT/'build/windows-avwifi-15035/check/sdk/usr/share/mingw-w64/include'
ENUM='a95664d2-9614-4f35-a746-de8db63617e6'
CLSID='bcde0395-e52f-467c-8e3d-c4579291692e'
TOPO='2a07407e-6497-4a18-9787-32f79bd0d98f'
PART='ae2de0e4-5bca-4f2d-aa46-5d13f8fdb3a9'
CONN='9c2c4058-23f5-41de-877a-df3af236a09e'
IKS='3cb4a69d-bb6f-4d2b-95b7-452d2c155db5'
SPEAKER='dff21ce1-f70f-11d0-b917-00a0c9223196'
AUDIO='6994ad04-93ef-11d0-a3cc-00a0c9223196'
# The labels and opaque IDs are fixture values, deliberately not PnP IDs.
TOP_ID={'Topology':'opaque-A','Wave':'opaque-B'}
# part -> topology, local ID, PartType, ConnectorType, DataFlow
GRAPH={'T1':('Topology',1,0,1,1),'T0':('Topology',0,0,4,0),
       'W1':('Wave',1,0,4,1),'DAC':('Wave',0x10000,1,None,None),'W0':('Wave',0,0,3,0)}
PEER={'E0':'T1','T0':'W1'}
INCOMING={'T1':'T0','W1':'DAC','DAC':'W0'}
E_FAIL=0x80004005

def slots():
    groups={'mmdeviceapi.h':['IMMDevice','IMMDeviceCollection','IMMDeviceEnumerator'],
            'devicetopology.h':['IPart','IConnector','IPartsList','IDeviceTopology','IKsFormatSupport'],
            'propsys.h':['IPropertyStore']}
    result={}
    for file,interfaces in groups.items():
        text=(SDK/file).read_text()
        for iface in interfaces:
            table=text.split('typedef struct '+iface+'Vtbl {',1)[1].split('} '+iface+'Vtbl;',1)[0]
            names=re.findall(r'STDMETHODCALLTYPE +[*]([A-Za-z0-9_]+)[)]',table)
            eq(names[:3],['QueryInterface','AddRef','Release'],iface+' slots');result[iface]=names
    return result

class Reader(Platform):
    def __init__(self,binary,case,layouts,format_reply):
        super().__init__(binary,case)
        self.layouts=layouts; self.format_reply=format_reply; self.objs={};self.refs=Counter()
        self.states=[];self.visited=[];self.queries=[];self.com_initialized=False
        self.api('CoInitializeEx',2,self.co_init);self.api('CoUninitialize',0,self.co_done)
        self.api('CoCreateInstance',5,self.create);self.api('CoTaskMemFree',1,self.co_free)
        self.api('PropVariantClear',1,self.clear)
    def co_init(self,reserved,model):
        eq((reserved,model,self.com_initialized),(0,2,False),'apartment');self.com_initialized=True;return 0
    def co_done(self): eq(self.com_initialized,True,'initialized COM');self.com_initialized=False
    def create(self,cls,outer,ctx,iid,out):
        eq((self.guid(cls),outer,ctx,self.guid(iid),self.com_initialized),(CLSID,0,1,ENUM,True),'enumerator activation')
        return self.give('IMMDeviceEnumerator','enumerator',out)
    def clear(self,v):
        typ=int.from_bytes(self.read(v,2),'little');check(typ in (0,31),'instance variant type')
        if typ==31: self.co_free(self.word(v+8))
        self.write(v,bytes(16));return 0
    def give(self,iface,who,out):
        k=(iface,who)
        if k not in self.objs:
            names=self.layouts[iface]; table=self.alloc(4*len(names)); obj=self.alloc(4,struct.pack('<I',table));self.objs[k]=obj
            for i,name in enumerate(names):
                fn=self.handler(iface,who,name)
                label=iface+':'+who+'.'+name
                if fn is None: addr=self.address(label)
                else:
                    def invoke(this,*args,fn=fn,obj=obj,k=k):
                        eq(this,obj,'COM this');check(self.refs[k]>0,'call without an interface reference');return fn(*args)
                    addr=self.api(label,1+len(inspect.signature(fn).parameters),invoke)
                self.setword(table+4*i,addr)
        self.refs[k]+=1;self.setword(out,self.objs[k]);return 0
    def handler(self,iface,who,name):
        def release(): self.refs[iface,who]-=1;return self.refs[iface,who]
        def scalar(out,v): self.setword(out,v);return 0
        def string(out,s): return scalar(out,self.ws_alloc(s))
        def enumer(flow,mask,out):
            eq((flow,mask),(0,15),'all render states');return self.give('IMMDeviceCollection','render',out)
        def resolve(opaque,out):
            labels={v:k for k,v in TOP_ID.items()};which=labels[self.ws(opaque)]
            return self.give('IMMDevice',which,out)
        def item(index,out): eq(index,0,'only endpoint');return self.give('IMMDevice','endpoint',out)
        def activate(iid,ctx,param,out):
            eq((who,self.guid(iid),ctx,param),('endpoint',TOPO,1,0),'topology activation');return self.give('IDeviceTopology','endpoint',out)
        def store(mode,out): eq(mode,0,'STGM_READ');return self.give('IPropertyStore',who,out)
        def state(out):
            eq(who,'endpoint','GetState target');v=1 if self.case=='active' or (self.states and self.case=='state-changed') else 4
            self.states.append(v);return scalar(out,v)
        def value(key,v):
            eq(self.key(key),INSTANCE,'device instance only');self.write(v,bytes(16))
            if who!='endpoint': self.write(v,struct.pack('<H',31));self.setword(v+8,self.ws_alloc(BOARD))
            return 0  # endpoint VT_EMPTY from the field snapshot; ownership must be proved by topology
        def connector(index,out):
            eq((who,index),('endpoint',0),'single endpoint connector');return self.give('IConnector','E0',out)
        def connected(out): return scalar(out,int(not(who=='T0' and self.case=='no-bridge')))
        def qi(iid,out):
            want=(PART,'IPart') if iface=='IConnector' else (CONN,'IConnector')
            eq(self.guid(iid),want[0],iface+' QueryInterface');return self.give(want[1],who,out)
        def local(out): self.visited.append(who);return scalar(out,GRAPH[who][1])
        def subtype(out): self.write(out,UUID(SPEAKER if who=='T1' else AUDIO).bytes_le);return 0
        def upstream_count(out): return scalar(out,2 if who=='DAC' and self.case=='ambiguous' else 1)
        def upstream(index,out): eq(index,0,'single incoming');return self.give('IPart',INCOMING[who],out)
        def support(ctx,iid,out):
            eq((who,ctx,self.guid(iid)),('W0',1,IKS),'activate format on wave host');return self.give('IKsFormatSupport','W0',out)
        def format_call(buf,n,out):
            idx=len(self.queries);eq((who,n,self.word(buf),self.word(out)),('W0',(64,104)[idx],n,0xffffffff),'reader format call')
            data=self.read(buf,n);q={'size':n,'sha256':digest(data)}
            if (n==64 and self.case=='short-error') or (n==104 and self.case=='full-error'):
                hr,yes=E_FAIL,None;q['provider']='ordinary failed HRESULT fixture'
            else:
                hr,yes,details=self.format_reply(data);q.update(details)
            if yes is not None: self.setword(out,yes)
            q.update(hresult=f'0x{hr:08x}',supported=None if yes is None else bool(yes));self.queries.append(q);return hr
        if name=='Release': return release
        methods={
            'IMMDeviceEnumerator':{'EnumAudioEndpoints':enumer,'GetDevice':resolve},
            'IMMDeviceCollection':{'GetCount':lambda out:scalar(out,1),'Item':item},
            'IMMDevice':{'Activate':activate,'OpenPropertyStore':store,'GetId':lambda out:string(out,'opaque-speaker'),'GetState':state},
            'IPropertyStore':{'GetValue':value},
            'IDeviceTopology':{'GetConnectorCount':lambda out:scalar(out,1),'GetConnector':connector,
                               'GetDeviceId':lambda out:string(out,TOP_ID[who])},
            'IConnector':{'QueryInterface':qi,'GetType':lambda out:scalar(out,GRAPH[who][3]),
                          'GetDataFlow':lambda out:scalar(out,GRAPH[who][4]),'IsConnected':connected,
                          'GetConnectedTo':lambda out:self.give('IConnector',PEER[who],out),
                          'GetDeviceIdConnectedTo':lambda out:string(out,TOP_ID['Topology'])},
            'IPart':{'QueryInterface':qi,'GetLocalId':local,'GetPartType':lambda out:scalar(out,GRAPH[who][2]),
                     'GetSubType':subtype,'EnumPartsIncoming':lambda out:self.give('IPartsList',who,out),
                     'GetTopologyObjects':lambda out:self.give('IDeviceTopology',GRAPH[who][0],out),'Activate':support},
            'IPartsList':{'GetCount':upstream_count,'GetPart':upstream},
            'IKsFormatSupport':{'IsFormatSupported':format_call}}
        return methods[iface].get(name)
    def run(self):
        text=super().run();eq((any(self.refs.values()),self.com_initialized),(False,False),'COM teardown');return text
