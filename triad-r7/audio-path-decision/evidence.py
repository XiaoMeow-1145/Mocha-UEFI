"""Pinned audio inputs, public ARM32 COM layouts, and linked filter fields."""
from pathlib import Path
import re
import runpy
import sys
from uuid import UUID

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
FIELD = runpy.run_path(str(HERE.parent / 'audio-field-decision/check.py'))
from inputs import DATA, LR, PC, R0, R5, R7, SP, STOP, TOP, builder_header, digest, dll, eq, execute, machine, put, translate, words
from compare import map_address
from unicorn.arm_const import UC_ARM_REG_R1 as R1, UC_ARM_REG_R2 as R2, UC_ARM_REG_R3 as R3, UC_ARM_REG_R6 as R6
from unicorn.arm_const import UC_ARM_REG_R9 as R9
host = FIELD['host']
CoupledReplay = FIELD['CoupledReplay']
ROOT = HERE.parents[1]
SDK = ROOT / 'build/windows-avwifi-15035/check/sdk/usr/share/mingw-w64/include'
UNKNOWN = '00000000-0000-0000-c000-000000000046'
TOPO = '2a07407e-6497-4a18-9787-32f79bd0d98f'
IPART = 'ae2de0e4-5bca-4f2d-aa46-5d13f8fdb3a9'
CONN = '9c2c4058-23f5-41de-877a-df3af236a09e'
IKS = '3cb4a69d-bb6f-4d2b-95b7-452d2c155db5'
LIST = '6daa848c-5eb0-45cc-aea5-998a2cda1ffb'
PRIVATE = '00bf79d8-20f2-4b3d-a648-d633308ccfe9'
AUDIO = '6994ad04-93ef-11d0-a3cc-00a0c9223196'
SPEAKER = 'dff21ce1-f70f-11d0-b917-00a0c9223196'
DAC = '507ae360-c554-11d0-8a2b-00a0c9255ac1'
NOT_FOUND = 0x80070490
GUARD = 0x63545132

def guid(b):
    return str(UUID(bytes_le=bytes(b)))

def hx(n):
    return '0x%08x' % n

def layouts(mm, builder):
    # Observe the stock builder preparing its five ARM32 arguments, stopping at BLX.
    u = machine(builder)
    frame, obj, vt = DATA+0x400, DATA+0x800, DATA+0xc00
    put(u,obj,vt)
    put(u,vt+12,STOP|1)  # identify the method it fetched; do not run a service here
    u.reg_write(R7,frame)
    u.reg_write(R9,obj)
    u.mem_write(frame+0x38,builder_header(builder))
    execute(u,builder.base+0x19bbc,builder.base+0x19be2)
    eq([u.reg_read(r) for r in (R0,R1,R2,R3,R5)]+[words(u,TOP)[0]],
       [obj,frame+0x38,64,0,STOP|1,frame+0x20],'builder call site')
    eq(bytes(u.mem_read(frame+0x38,64)),builder_header(builder),'untouched builder probe')
    header = (SDK / 'devicetopology.h').read_text()
    device = (SDK / 'mmdeviceapi.h').read_text()
    expected = {
        'IMMDevice': {3:'Activate'},
        'IDeviceTopology': {3:'GetConnectorCount',4:'GetConnector',9:'GetSignalPath'},
        'IConnector': {3:'GetType',4:'GetDataFlow',7:'IsConnected',8:'GetConnectedTo'},
        'IPart': {4:'GetLocalId',7:'GetSubType',12:'GetTopologyObjects',13:'Activate'},
        'IPartsList': {3:'GetCount',4:'GetPart'},
        'IKsFormatSupport': {3:'IsFormatSupported'},
    }
    for iface, slots in expected.items():
        text = device if iface == 'IMMDevice' else header
        vt = text.split('typedef struct '+iface+'Vtbl {',1)[1].split('} '+iface+'Vtbl;',1)[0]
        names = re.findall(r'STDMETHODCALLTYPE +[*]([A-Za-z0-9_]+)[)]', vt)
        eq(names[:3], ['QueryInterface','AddRef','Release'], iface)
        eq([names[i] for i in slots], list(slots.values()), iface+' COM slots')
        if iface == 'IKsFormatSupport':
            eq(' '.join(vt.split()).split('*IsFormatSupported)(')[1].split(');')[0].strip(),
               'IKsFormatSupport *This, PKSDATAFORMAT pKsFormat, DWORD cbFormat, WINBOOL *pbSupported', 'format ABI')
    for method,params,text in (
        ('GetSignalPath','IDeviceTopology *This, IPart *pIPartFrom, IPart *pIPartTo, WINBOOL bRejectMixedPaths, IPartsList **ppParts',header),
        ('GetTopologyObjects','IPart *This, IDeviceTopology **ppTopology',header),
        ('Activate','IPart *This, DWORD dwClsContext, REFIID refiid, void **ppvObject',header),
        ('Activate','IMMDevice *This, REFIID iid, DWORD dwClsCtx, PROPVARIANT *pActivationParams, void **ppv',device)):
        eq(('*'+method+')( '+params+');') in ' '.join(text.split()),True,method+' signature')
    for item in ('In = 0','Out = 1','Unknown_Connector = 0','Physical_Internal = 1',
                 'Physical_External = 2','Software_IO = 3','Software_Fixed = 4'):
        eq(item in header, True, 'public enum '+item)
    for rva, label in ((0x3030,PRIVATE),(0x30d4,TOPO),(0x312c,UNKNOWN),(0x310c,CONN),
                       (0x329c,IPART),(0x3408,IKS),(0x3368,LIST)):
        eq(guid(mm.image[rva:rva+16]),label,'15035 interface '+hex(rva))
    eq(guid(builder.image[0x2ea4:0x2eb4]),PRIVATE,'builder service IID')
    tables = {'method':(0x1244+12,0x148d1),'predicate':(0x1294,0x106b1),
              'get_bool':(0x1294+4,0x256b1),'is_format_supported':(0x1690+12,0x22861),
              'connector_type':(0x15f4+12,0x1ba11),'connector_flow':(0x15f4+16,0x1b9e1),
              'output_count':(0x152c+12,0x1e641),'output_part':(0x152c+16,0x1e581)}
    for k,(off,rva) in tables.items(): eq(mm.words(off)[0],mm.base+rva,k)
    return {'sdk_headers_sha256':{f:digest((SDK/f).read_bytes()) for f in ('devicetopology.h','mmdeviceapi.h')},
            'pointer_bytes':4, 'BOOL_bytes':4, 'vtable_slot_offsets':{
                k:{v:4*i for i,v in d.items()} for k,d in expected.items()},
            'builder_call':{'site_rva':'0x19be2','slot_offset':12,'r0':'this','r1':'frame+0x38',
                            'r2':u.reg_read(R2),'r3':u.reg_read(R3),'stack0':'IPartsList**=frame+0x20'},
            'private_service_iid':PRIVATE,
            'held_thumb_targets':{k:hex(r) for k,(_,r) in tables.items()}}

def linked_fields(label, port):
    field = FIELD['field']
    rawmap = (field.COMPANION if label == 'signed' else field.OUT/label/'MochaAud.map').read_bytes()
    eq(digest(rawmap),port.identity['map_sha256'],'matching link map')
    text = rawmap.decode('ascii').replace(chr(13),'')
    d = port.img
    def guid_at(va):
        i = d.checked_rva(va,16)
        return guid(d.image[i:i+16])
    def pins(name):
        va = map_address(text,'?'+name+'Filter@@3UPCFILTER_DESCRIPTOR@@A',d)
        w = d.words(va,12)
        eq((w[2],w[3],w[5]),(64,2,16),'PCFILTER_DESCRIPTOR stride/count')
        values = []
        for i in range(w[3]):
            p = d.words(w[4]+w[2]*i,16)
            values.append(dict(id=i,ks_dataflow=p[10],ks_communication=p[11],category=guid_at(p[12])))
        nodes = [guid_at(d.words(w[7]+i*w[5],4)[2]) for i in range(w[6])]
        edges = [list(d.words(w[9]+i*16,4)) for i in range(w[8])]
        return dict(rva=hex(va-d.base),pins=values,nodes=nodes,connections=edges)
    w,t = pins('Wave'),pins('Topology')
    for f,want in ((w,[(1,1,AUDIO),(2,0,AUDIO)]),(t,[(1,0,AUDIO),(2,0,SPEAKER)])):
        eq([(p['ks_dataflow'],p['ks_communication'],p['category']) for p in f['pins']],want,'linked pin fields')
    end = 0xffffffff
    eq((w['nodes'],t['nodes'],w['connections'],t['connections']),
       ([DAC],[],[[end,0,0,1],[0,0,end,1]],[[end,0,end,1]]),'linked render edges')
    return {'Wave':w,'Topology':t}

def classify(mm, crt, pin, connected, force_nonsw=False):
    # Execute the stock KS->COM direction conversion and classifier as one block.
    # The presence field is a topology fixture, not a recorded PHYSICALCONNECTION.
    u = machine(mm,crt)
    put(u,mm.imports[b'memcmp'],crt.exports[b'memcmp'])
    frame, connector = DATA+0x100,DATA+0x400
    put(u,frame+0x30,pin['ks_dataflow'],0 if force_nonsw else pin['ks_communication'],int(connected))
    u.mem_write(frame+0x3c,UUID(pin['category']).bytes_le)
    u.reg_write(R7,frame)
    u.reg_write(R6,connector)
    execute(u,mm.base+0x1f5f6,mm.base+0x1f612)
    eq(u.reg_read(R0),0,'connector classifier HRESULT')
    return words(u,connector+0x88,2)
