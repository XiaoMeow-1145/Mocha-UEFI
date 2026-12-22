#!/usr/bin/env python3
"""Run the shipped Thumb miniport OID, indication and MSDU code with WDK layouts and modeled boundaries."""
import hashlib
import json
import re
import runpy
import struct
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = runpy.run_path(str(HERE.parent / 'wifi/build_paths.py'))['OUTPUT'] / 'wifi-ndis'

# The cross compiler, not the host ABI, determines all structure sizes and offsets.
FIELDS = {
    'STA': 'ready hw swOn radioPresent filter power mac fm',
    'MW_WIN_BUS': 'f2_file',
    'NDIS_OID_REQUEST': 'RequestType RequestId DATA.SET_INFORMATION.Oid DATA.SET_INFORMATION.InformationBuffer DATA.SET_INFORMATION.InformationBufferLength DATA.QUERY_INFORMATION.BytesWritten DATA.METHOD_INFORMATION.InputBufferLength DATA.METHOD_INFORMATION.OutputBufferLength DATA.METHOD_INFORMATION.BytesWritten DATA.METHOD_INFORMATION.BytesNeeded',
    'DOT11_SCAN_REQUEST_V2': 'dot11BSSType dot11BSSID dot11ScanType ucBuffer',
    'struct mw_bss': 'ssid bssid channel beacon_period capability rssi_dbm ies ie_size',
    'struct mw_callbacks': 'bss scan_done link ethernet',
    'struct mw_join_params': 'bssid security association_ies ie_size',
    'struct mw_key': 'index pairwise peer ccmp',
    'DOT11_BYTE_ARRAY': 'ucBuffer uNumOfBytes',
    'DOT11_BSS_ENTRY': 'dot11BSSID lRSSI uBufferLength ucBuffer',
    'DOT11_SSID_LIST': 'SSIDs', 'DOT11_AUTH_ALGORITHM_LIST': 'AlgorithmIds',
    'DOT11_CIPHER_ALGORITHM_LIST': 'AlgorithmIds',
    'DOT11_CIPHER_KEY_MAPPING_KEY_VALUE': 'PeerMacAddr AlgorithmId Direction usKeyLength ucKey',
    'DOT11_CIPHER_DEFAULT_KEY_VALUE': 'uKeyIndex AlgorithmId usKeyLength ucKey',
    'DOT11_KEY_ALGO_CCMP': 'ulCCMPKeyLength ucCCMPKey',
    'DOT11_PORT_STATE_NOTIFICATION': 'PeerMac bOpen',
    'NDIS_STATUS_INDICATION': 'StatusCode RequestId StatusBuffer StatusBufferSize',
    'DOT11_ASSOCIATION_COMPLETION_PARAMETERS': 'uStatus bPortAuthorized uAssocReqOffset uAssocReqSize uAssocRespOffset uAssocRespSize',
    'DOT11_CONNECTION_COMPLETION_PARAMETERS': 'uStatus',
    'NET_BUFFER_LIST': 'FirstNetBuffer NetBufferListInfo[MediaSpecificInformation]', 'NET_BUFFER': 'DataLength',
    'DOT11_EXTSTA_RECV_CONTEXT': 'uChCenterFrequency',
}
CONSTANTS = '''MW_SCAN_BAND_ALL NdisRequestSetInformation NdisRequestMethod NdisDeviceStateD0 NDIS_OBJECT_TYPE_DEFAULT
NDIS_STATUS_SUCCESS NDIS_STATUS_BUFFER_OVERFLOW DOT11_DIR_BOTH DOT11_AUTH_ALGO_RSNA_PSK DOT11_CIPHER_ALGO_CCMP
NDIS_STATUS_DOT11_SCAN_CONFIRM NDIS_STATUS_DOT11_CONNECTION_START NDIS_STATUS_DOT11_ASSOCIATION_START
NDIS_STATUS_DOT11_ASSOCIATION_COMPLETION NDIS_STATUS_DOT11_CONNECTION_COMPLETION NDIS_STATUS_DOT11_DISASSOCIATION
NDIS_PACKET_TYPE_DIRECTED NDIS_PACKET_TYPE_BROADCAST NDIS_RECEIVE_FLAGS_RESOURCES dot11_BSS_type_infrastructure dot11_scan_type_auto
OID_GEN_CURRENT_PACKET_FILTER OID_DOT11_SCAN_REQUEST OID_DOT11_ENUM_BSS_LIST OID_DOT11_DESIRED_SSID_LIST
OID_DOT11_ENABLED_AUTHENTICATION_ALGORITHM OID_DOT11_ENABLED_UNICAST_CIPHER_ALGORITHM OID_DOT11_ENABLED_MULTICAST_CIPHER_ALGORITHM
OID_DOT11_CONNECT_REQUEST OID_DOT11_CIPHER_DEFAULT_KEY OID_DOT11_CIPHER_KEY_MAPPING_KEY OID_DOT11_PORT_STATE_NOTIFICATION'''.split()

def layout(cc, flags, work):
    expressions = {name: name for name in CONSTANTS}
    for typ, fields in FIELDS.items():
        expressions[typ] = f'sizeof({typ})'
        for field in fields.split():
            expressions[typ + '.' + field] = f'__builtin_offsetof({typ},{field})'
    source = work / 'model-layout.c'
    ir = work / 'model-layout.ll'
    source.write_text('#include "sta.h"\nconst unsigned layout[] = {' + ',\n'.join(expressions.values()) + '};\n')
    subprocess.run([cc, *flags, '-I'+str(HERE), '-S', '-emit-llvm', source, '-o', ir], check=True)
    row = next(line for line in ir.read_text().splitlines() if line.startswith('@layout ='))
    values = re.findall(r'i32 (-?[0-9]+)', row)
    return dict(zip(expressions, (int(x) & 0xffffffff for x in values), strict=True))

class Model:
    def __init__(self, image, symbols, layouts):
        import pefile
        from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
        from unicorn.arm_const import UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC
        self.u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.u.reg_write(UC_ARM_REG_C1_C0_2, 0xf00000)
        self.u.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        pe = pefile.PE(str(image)); base = pe.OPTIONAL_HEADER.ImageBase
        data = pe.get_memory_mapped_image(); self.u.mem_map(base, (pe.OPTIONAL_HEADER.SizeOfImage+4095)&~4095)
        self.u.mem_write(base, data)
        self.u.mem_map(0x10000000, 0x800000); self.heap = 0x10010000; self.stack = 0x107ff000
        self.d = layouts; self.sym = {}; self.hooks = {}; self.events = []; self.sent = []; self.received = []
        self.scan_calls = 0; self.joins = []; self.port = []; self.keys = []; self.checks = []
        # Private names may coincide across objects; callbacks are obtained through StaCallbacks.
        for line in symbols.read_text().splitlines():
            match = re.match(r'\s*\w+:\w+\s+(\S+)\s+([0-9a-fA-F]{16})\s+', line)
            if match: self.sym.setdefault(match[1], int(match[2],16))
        self.ret = 0x10001000; self.trap = 0x10002000
        self.u.mem_write(self.ret, b'pG')
        self.ndis = {item.name.decode():item.address for dll in pe.DIRECTORY_ENTRY_IMPORT for item in dll.imports}
        self.mdl = self.alloc(64); self.packet = b''

    def alloc(self, data):
        if isinstance(data, int): data = bytes(data)
        addr = self.heap; self.heap = (addr+len(data)+15)&~15
        assert self.heap < self.stack-0x10000
        if data: self.u.mem_write(addr, bytes(data))
        return addr

    def get(self, addr, n): return bytes(self.u.mem_read(addr,n))
    def word(self, addr): return int.from_bytes(self.get(addr,4),'little')
    def put(self, addr, v, n=4): self.u.mem_write(addr,int(v).to_bytes(n,'little',signed=v<0))
    def field(self, base, typ, name): return base + self.d[typ+'.'+name]
    def wfield(self, base, typ, name, v, n=4): self.put(self.field(base,typ,name),v,n)
    def rfield(self, base, typ, name): return self.word(self.field(base,typ,name))

    def hook(self, name, function, count):
        from unicorn import UC_HOOK_CODE
        from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC
        if name in self.ndis:
            address=self.trap; self.trap+=4; self.put(self.ndis[name],address|1)
        else: address=self.sym[name]&~1
        self.u.mem_write(address,b'pG')
        def run(cpu,pc,size,context):
            args=[cpu.reg_read(UC_ARM_REG_R0+i) if i<4 else self.word(cpu.reg_read(UC_ARM_REG_SP)+4*(i-4)) for i in range(count)]
            value=function(*args)
            if value is not None: cpu.reg_write(UC_ARM_REG_R0,value&0xffffffff)
            cpu.reg_write(UC_ARM_REG_PC,cpu.reg_read(UC_ARM_REG_LR))
        self.hooks[name]=self.u.hook_add(UC_HOOK_CODE,run,begin=address,end=address)

    def call(self, name, *args):
        from unicorn.arm_const import UC_ARM_REG_R0,UC_ARM_REG_SP,UC_ARM_REG_LR,UC_ARM_REG_PC
        address=self.sym[name] if isinstance(name,str) else name
        self.u.reg_write(UC_ARM_REG_SP,self.stack); self.u.reg_write(UC_ARM_REG_LR,self.ret|1)
        for i,v in enumerate(args):
            if i<4: self.u.reg_write(UC_ARM_REG_R0+i,v)
            else: self.put(self.stack+4*(i-4),v)
        try: self.u.emu_start(address|1,self.ret,count=500000)
        except Exception as exc: raise RuntimeError(f'{name} PC {self.u.reg_read(UC_ARM_REG_PC):#x} after {self.checks}') from exc
        assert self.u.reg_read(UC_ARM_REG_PC)==self.ret, name
        return self.u.reg_read(UC_ARM_REG_R0)

    def header(self, addr, typ): self.u.mem_write(addr,struct.pack('<BBH',self.d['NDIS_OBJECT_TYPE_DEFAULT'],1,self.d[typ]))

    def request(self, oid, buf=0, size=0, *, method=False, out=0):
        typ='NDIS_OID_REQUEST'; r=self.alloc(self.d[typ]); w=lambda key,v:self.wfield(r,typ,key,v)
        w('RequestType',self.d['NdisRequestMethod' if method else 'NdisRequestSetInformation']);w('RequestId',0x321)
        w('DATA.SET_INFORMATION.Oid', self.d['OID_'+oid]); w('DATA.SET_INFORMATION.InformationBuffer',buf)
        if method:
            w('DATA.METHOD_INFORMATION.InputBufferLength',size);w('DATA.METHOD_INFORMATION.OutputBufferLength',out)
        else: w('DATA.SET_INFORMATION.InformationBufferLength',size)
        return self.call('StaOidWork',self.s,r)

    def indicate(self, handle, ind):
        typ='NDIS_STATUS_INDICATION'; rd=lambda f:self.rfield(ind,typ,f)
        self.events.append((rd('StatusCode'),rd('RequestId'),self.get(rd('StatusBuffer'),rd('StatusBufferSize'))))

    def assoc_frames(self, fm, req, rc, rn, rsp, sc, sn, reassoc):
        self.u.mem_write(req,self.req);self.u.mem_write(rsp,self.resp);self.put(rn,len(self.req));self.put(sn,len(self.resp));self.put(reassoc,0)
        return 0

    def add_key(self,fm,k):
        t='struct mw_key';self.keys.append((self.rfield(k,t,'pairwise'),self.rfield(k,t,'index'),self.get(self.field(k,t,'ccmp'),16)));return 0

    def on_receive(self, handle, nbl, port, num, flags):
        assert flags & self.d['NDIS_RECEIVE_FLAGS_RESOURCES'] and num==1 and port==0
        rx=self.rfield(nbl,'NET_BUFFER_LIST','NetBufferListInfo[MediaSpecificInformation]');assert self.rfield(rx,'DOT11_EXTSTA_RECV_CONTEXT','uChCenterFrequency')==2437000
        self.received.append(self.packet)

    def add_hooks(self):
        self.hook('RtlCompareMemory',lambda x,y,n:next((i for i,(a,b) in enumerate(zip(self.get(x,n),self.get(y,n))) if a!=b),n),3)
        self.hook('KeQuerySystemTime',lambda p:self.put(p,132000000000000000,8),1)
        self.hook('KeQueryInterruptTime',lambda:200000,0)
        self.hook('ExAllocatePoolWithTag',lambda typ,n,tag:self.alloc(n),3);self.hook('ExFreePoolWithTag',lambda p,t:None,2)
        self.hook('NdisMIndicateStatusEx',self.indicate,2)
        def scan(f,ssid,bands,passive):
            assert bands == self.d['MW_SCAN_BAND_ALL'] and passive == 0
            self.scan_calls+=1;return 0
        def join(f,j): self.joins.append((self.get(self.field(j,'struct mw_join_params','bssid'),6),self.rfield(j,'struct mw_join_params','security')));return 0
        self.hook('mw_scan_mode',scan,4);self.hook('mw_join',join,2);self.hook('mw_phase',lambda f:3,1);self.hook('mw_assoc_frames',self.assoc_frames,8)
        self.hook('mw_set_port',lambda f,v:self.port.append(v) or 0,2);self.hook('mw_set_key',self.add_key,2)
        self.hook('mw_send_ethernet',lambda f,b,n:self.sent.append(self.get(b,n)) or 0,3)
        self.hook('NdisGetDataBuffer',lambda nb,n,s,a,o:self.nbdata,5)
        def mdl(buf,n,*rest):self.packet=self.get(buf,n);return self.mdl
        self.hook('IoAllocateMdl',mdl,5);self.hook('IoFreeMdl',lambda p:None,1);self.hook('MmBuildMdlForNonPagedPool',lambda p:None,1)
        self.hook('NdisAllocateNetBufferAndNetBufferList',lambda pool,ct,back,mdl,off,sz:self.alloc(self.d['NET_BUFFER_LIST']),6)
        self.hook('NdisFreeNetBufferList',lambda n:None,1);self.hook('NdisMIndicateReceiveNetBufferLists',self.on_receive,5)

    def counted(self, typ, field, data):
        off=self.d[typ+'.'+field];size=max(self.d[typ],off+len(data));buf=self.alloc(size);self.header(buf,typ);self.put(buf+4,1);self.put(buf+8,1);self.u.mem_write(buf+off,data);return buf,size

    def test(self):
        d=self.d;self.add_hooks();self.s=self.alloc(d['STA']);s=self.s
        self.call('StaConfigReset',s)
        for f in ('ready','hw'):self.wfield(s,'STA',f,1)
        for f in ('radioPresent','swOn'):self.wfield(s,'STA',f,1,1)
        self.wfield(s,'STA','power',d['NdisDeviceStateD0']);self.wfield(s,'STA','fm',self.alloc(16))
        station=bytes.fromhex('021020304050');ap=bytes.fromhex('0260708090a0');other=bytes.fromhex('02bb99887766')
        self.u.mem_write(self.field(s,'STA','mac'),station);cb=self.alloc(d['struct mw_callbacks']);self.call('StaCallbacks',s,cb)
        def callback(f,*args):self.call(self.rfield(cb,'struct mw_callbacks',f),s,*args)
        typ='DOT11_SCAN_REQUEST_V2';buf=self.alloc(d[typ]);self.wfield(buf,typ,'dot11BSSType',d['dot11_BSS_type_infrastructure']);self.wfield(buf,typ,'dot11ScanType',d['dot11_scan_type_auto']);self.u.mem_write(self.field(buf,typ,'dot11BSSID'),b'\xff'*6)
        assert self.request('DOT11_SCAN_REQUEST',buf,d[typ])==0;assert not self.events;self.call('StaStartOps',s);assert self.scan_calls==1 and not self.events
        ssid=b'controlled-fixture';rsn=bytes.fromhex('30140100000fac040100000fac040100000fac020000');ies=bytes((0,len(ssid)))+ssid+rsn
        typ='struct mw_bss';b=self.alloc(d[typ]);self.put(self.field(b,typ,'ssid'),len(ssid));self.u.mem_write(self.field(b,typ,'ssid')+4,ssid);self.u.mem_write(self.field(b,typ,'bssid'),ap)
        for field,v in {'channel':6,'capability':0x11,'beacon_period':100,'rssi_dbm':-47,'ies':self.alloc(ies),'ie_size':len(ies)}.items():self.wfield(b,typ,field,v)
        callback('bss',b);callback('scan_done',0);self.call('StaWorkEvents',s)
        assert self.events==[(d['NDIS_STATUS_DOT11_SCAN_CONFIRM'],0x321,bytes(4))]
        buf=self.alloc(4096);assert self.request('DOT11_ENUM_BSS_LIST',buf,method=True,out=8)==d['NDIS_STATUS_BUFFER_OVERFLOW'];assert self.request('DOT11_ENUM_BSS_LIST',buf,method=True,out=4096)==0
        entry=buf+d['DOT11_BYTE_ARRAY.ucBuffer'];assert self.get(self.field(entry,'DOT11_BSS_ENTRY','dot11BSSID'),6)==ap and self.get(self.field(entry,'DOT11_BSS_ENTRY','ucBuffer'),len(ies))==ies
        self.checks.append('scan request, pending confirmation, callback RequestId and observed BSS enumeration')
        for oid,typ,field,payload in [('DESIRED_SSID_LIST','DOT11_SSID_LIST','SSIDs',struct.pack('<I32s',len(ssid),ssid)),('ENABLED_AUTHENTICATION_ALGORITHM','DOT11_AUTH_ALGORITHM_LIST','AlgorithmIds',struct.pack('<I',d['DOT11_AUTH_ALGO_RSNA_PSK'])),('ENABLED_UNICAST_CIPHER_ALGORITHM','DOT11_CIPHER_ALGORITHM_LIST','AlgorithmIds',struct.pack('<I',d['DOT11_CIPHER_ALGO_CCMP'])),('ENABLED_MULTICAST_CIPHER_ALGORITHM','DOT11_CIPHER_ALGORITHM_LIST','AlgorithmIds',struct.pack('<I',d['DOT11_CIPHER_ALGO_CCMP']))]:
            assert self.request('DOT11_'+oid,*self.counted(typ,field,payload))==0
        self.req=b'\x11\x00\x01\x00'+rsn;self.resp=b'\x11\x00\x00\x00\x01\xc0'+rsn
        assert self.request('DOT11_CONNECT_REQUEST')==0;self.call('StaStartOps',s);assert self.joins==[(ap,1)]
        assert [e[0] for e in self.events[1:]]==[d['NDIS_STATUS_DOT11_CONNECTION_START'],d['NDIS_STATUS_DOT11_ASSOCIATION_START']]
        callback('link',1,self.alloc(ap),0,0);self.call('StaWorkEvents',s)
        code,_,body=self.events[3];typ='DOT11_ASSOCIATION_COMPLETION_PARAMETERS';value=lambda f:struct.unpack_from('<I',body,d[typ+'.'+f])[0]
        assert code==d['NDIS_STATUS_DOT11_ASSOCIATION_COMPLETION'] and value('uStatus')==0 and body[d[typ+'.bPortAuthorized']]==0
        for name,part in [('Req',self.req),('Resp',self.resp)]:
            off=value('uAssoc'+name+'Offset');assert body[off:off+value('uAssoc'+name+'Size')]==part
        assert self.events[4][0]==d['NDIS_STATUS_DOT11_CONNECTION_COMPLETION'] and self.port==[0]
        self.checks.append('RSNA-PSK/CCMP selection, link callback, association frame bodies and initially closed port')
        filt=struct.pack('<I',d['NDIS_PACKET_TYPE_DIRECTED']|d['NDIS_PACKET_TYPE_BROADCAST']);assert self.request('GEN_CURRENT_PACKET_FILTER',self.alloc(filt),4)==0
        def send(etype):
            eth=other+station+etype+b'payload';w=b'\x08\x01\x00\x00'+ap+station+other+bytes(2)+bytes.fromhex('aaaa03000000')+eth[12:]
            nb=self.alloc(d['NET_BUFFER']);nbl=self.alloc(d['NET_BUFFER_LIST']);self.wfield(nb,'NET_BUFFER','DataLength',len(w));self.wfield(nbl,'NET_BUFFER_LIST','FirstNetBuffer',nb);self.nbdata=self.alloc(w)
            return self.call('StaTransmit',s,nbl),eth
        status,_=send(b'\x08\x00');assert status!=0 and not self.sent
        status,eth=send(b'\x88\x8e');assert status==0 and self.sent==[eth]
        incoming=station+other+b'\x08\x00'+b'payload';callback('ethernet',self.alloc(incoming),len(incoming));assert not self.received
        typ='DOT11_PORT_STATE_NOTIFICATION';port=self.alloc(d[typ]);self.header(port,typ);self.u.mem_write(self.field(port,typ,'PeerMac'),ap);self.wfield(port,typ,'bOpen',1,1)
        assert self.request('DOT11_PORT_STATE_NOTIFICATION',port,d[typ])!=0
        key=bytes(range(16));typ='DOT11_KEY_ALGO_CCMP';ccmp=bytearray(d[typ+'.ucCCMPKey']+16);struct.pack_into('<I',ccmp,d[typ+'.ulCCMPKeyLength'],16);ccmp[-16:]=key
        typ='DOT11_CIPHER_KEY_MAPPING_KEY_VALUE';mapping=bytearray(d[typ+'.ucKey']+len(ccmp));mapping[d[typ+'.PeerMacAddr']:d[typ+'.PeerMacAddr']+6]=ap;struct.pack_into('<I',mapping,d[typ+'.AlgorithmId'],d['DOT11_CIPHER_ALGO_CCMP']);struct.pack_into('<I',mapping,d[typ+'.Direction'],d['DOT11_DIR_BOTH']);struct.pack_into('<H',mapping,d[typ+'.usKeyLength'],len(ccmp));mapping[-len(ccmp):]=ccmp
        typ='DOT11_BYTE_ARRAY';total=d[typ+'.ucBuffer']+len(mapping);k=self.alloc(total);self.header(k,typ);self.wfield(k,typ,'uNumOfBytes',len(mapping));self.u.mem_write(self.field(k,typ,'ucBuffer'),bytes(mapping));assert self.request('DOT11_CIPHER_KEY_MAPPING_KEY',k,total)==0
        typ='DOT11_CIPHER_DEFAULT_KEY_VALUE';total=d[typ+'.ucKey']+len(ccmp);k=self.alloc(total);self.header(k,typ);self.wfield(k,typ,'uKeyIndex',2);self.wfield(k,typ,'AlgorithmId',d['DOT11_CIPHER_ALGO_CCMP']);self.wfield(k,typ,'usKeyLength',len(ccmp),2);self.u.mem_write(self.field(k,typ,'ucKey'),bytes(ccmp));assert self.request('DOT11_CIPHER_DEFAULT_KEY',k,total)==0
        assert self.keys==[(1,0,key),(0,2,key)];assert self.request('DOT11_PORT_STATE_NOTIFICATION',port,d['DOT11_PORT_STATE_NOTIFICATION'])==0 and self.port==[0,1]
        status,eth=send(b'\x08\x00');assert status==0 and self.sent[-1]==eth
        callback('ethernet',self.alloc(incoming),len(incoming));w=self.received[-1];assert w[:2]==b'\x08\x02' and w[4:10]==station and w[10:16]==ap and w[16:22]==other and w[30:]==incoming[12:]
        callback('link',0,self.alloc(ap),0,3);self.call('StaWorkEvents',s);assert send(b'\x08\x00')[0]!=0 and any(code==d['NDIS_STATUS_DOT11_DISASSOCIATION'] for code,_,_ in self.events)
        self.checks.append('EAPOL before authorization, pairwise/group key mapping, port-open, NBL TX/RX and disconnect')
        return {'execution':'Unicorn Thumb, actual miniport instructions', 'modeled':['NDIS and NT services','FullMAC API callbacks, AP and SDIO'], 'passed':self.checks,'hardware_tested':False}

def verify(image, symbols, layouts):
    result=Model(image,symbols,layouts).test();result['image_sha256']=hashlib.sha256(image.read_bytes()).hexdigest();return result

if __name__=='__main__':
    info=json.loads((OUT/'build.json').read_text())
    print(json.dumps(verify(OUT/'MochaWlan.sys',OUT/'MochaWlan.map',info['model_layout']),indent=2))
