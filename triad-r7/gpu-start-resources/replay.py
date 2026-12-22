"""Execute compiled ARM Thumb functions on ordinary guarded byte buffers; no OS or PnP provider."""
from collections import Counter
from itertools import permutations
import struct

import pefile
import unicorn as uc
from unicorn import arm_const as ar

PAGE = 4096
DATA, IFR, OUT, STACK, STOP, CB, PROP = [x << 20 for x in range(32,39)]
END = DATA + PAGE
DEST = OUT + PAGE - 64
SP = STACK + PAGE - 16
PDO, HANDLE = 0x12340100, 0x50fed000  # opaque comparison tokens, unmapped
ARG = (ar.UC_ARM_REG_R0, ar.UC_ARM_REG_R1, ar.UC_ARM_REG_R2, ar.UC_ARM_REG_R3)
SAVED = tuple(getattr(ar, 'UC_ARM_REG_R'+str(i)) for i in range(4,12))
P32 = lambda *v: struct.pack('<'+'I'*len(v), *v)
SUCCESS, INVALID, BAD, NO_DEV, TOO_SMALL, FAILED = 0,0xc000000d,0xc0000182,0xc000000e,0xc0000023,0xc0000001
ID = r'ACPI\MOCH0016'


def need(v, why):
    if not v:
        raise AssertionError(why)


def utf16(s):
    return s.encode('utf-16-le')


def multi(*v):
    return utf16('\0'.join(v)+'\0\0')


class Thumb:
    def __init__(self, image):
        pe = pefile.PE(str(image)); h = pe.OPTIONAL_HEADER; base = h.ImageBase
        self.sym = {s.name.decode().replace('MochaGpu',''):base+s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols}
        self.u = u = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB | uc.UC_MODE_LITTLE_ENDIAN)
        u.mem_map(base,h.SizeOfImage,uc.UC_PROT_READ); u.mem_write(base,pe.get_memory_mapped_image())
        for s in pe.sections:
            if s.Characteristics & 0x20000000:
                u.mem_protect(base+s.VirtualAddress, (max(s.Misc_VirtualSize,s.SizeOfRawData)+PAGE-1) & -PAGE,
                              uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        for loc in (DATA,IFR): u.mem_map(loc,PAGE,uc.UC_PROT_READ)
        for loc in (OUT,STACK): u.mem_map(loc,PAGE,uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        for addr in (STOP, CB, PROP):
            u.mem_map(addr, PAGE, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
            u.mem_write(addr,b'\x70\x47')  # bx lr: only the return edge, no guest system code
        imports = [s for d in pe.DIRECTORY_ENTRY_IMPORT for s in d.imports]
        need([s.name for s in imports] == [b'IoGetDeviceProperty'],'unexpected DDI call surface')
        u.mem_write(imports[0].address,P32(PROP|1))
        u.hook_add(uc.UC_HOOK_CODE,self.observe,begin=CB,end=CB)
        u.hook_add(uc.UC_HOOK_CODE,self.observe,begin=PROP,end=PROP)
        self.trace = []; self.cfg = {}

    def observe(self,u,addr,size,_):
        r0,r1,r2,r3 = (u.reg_read(r) for r in ARG); c = self.cfg
        if addr == CB:
            need(r0 == HANDLE, 'incorrect dxgkrnl device handle')
            self.trace.append('info'); status = c.get('info_status',0)
            if not status:
                u.mem_write(r1+4,P32(c.get('pdo',PDO)))
                u.mem_write(r1+16,P32(self.lptr))
        else:
            need(r0 == PDO and r1 in (0xf,1), 'wrong PDO/property (no compatible-ID fallback allowed)')
            what = 'enumerator' if r1 == 0xf else 'hardware_id'
            self.trace.append(what)
            status = c.get(what+'_status',0)
            if not status:
                data = c.get(what,utf16('ACPI\0') if what == 'enumerator' else multi(ID))
                n = c.get(what+'_bytes',len(data)); (length_out,) = struct.unpack('<I',u.mem_read(u.reg_read(ar.UC_ARM_REG_SP),4))
                need(r2 == 512 and len(data) <= r2, 'bad IoGetDeviceProperty buffer size')
                if data: u.mem_write(r3,data)
                u.mem_write(length_out,P32(n))
        for r in ARG[1:]: u.reg_write(r,0xd15ea5ed)
        u.reg_write(ARG[0],status)

    def at_end(self,b):
        need(len(b) <= PAGE, 'oversized fixture'); addr = END-len(b)
        if b: self.u.mem_write(addr,b)
        return addr

    def call(self,fn,args):
        u = self.u; self.trace = []
        for r in ARG: u.reg_write(r,0xdeadbaad)
        for r,a in zip(ARG,args): u.reg_write(r,a)
        save = tuple(0x60001000+16*i for i in range(len(SAVED)))
        for r,v in zip(SAVED,save): u.reg_write(r,v)
        for i,v in enumerate(args[4:]): u.mem_write(SP+i*4,P32(v))
        u.reg_write(ar.UC_ARM_REG_SP,SP); u.reg_write(ar.UC_ARM_REG_LR,STOP|1)
        u.emu_start(self.sym[fn]|1,STOP,count=50000)
        need(u.reg_read(ar.UC_ARM_REG_SP) == SP and u.reg_read(ar.UC_ARM_REG_PC) == STOP and
             tuple(u.reg_read(r) for r in SAVED) == save, fn+' did not return with ARM ABI preserved')
        return u.reg_read(ARG[0])

    def invoke(self,fn,args,expected,blob,output=DEST,prime=True):
        # The hardware inputs and image are read-only; check *all* of the output page.
        if prime: self.u.mem_write(OUT,b'\xa5'*PAGE)
        before = bytes(self.u.mem_read(OUT,PAGE)); want = bytearray(before)
        if blob is not None: want[output-OUT:output-OUT+len(blob)] = blob
        status = self.call(fn,args)
        need(expected is None or status == expected, f'{fn}: status {status:#010x}, expected {expected!r}')
        need(bytes(self.u.mem_read(OUT,PAGE)) == want, fn+' wrong output/guard or stale bytes')

    def collect(self,b,c,st,blob,trace,prime=True):
        self.cfg = c; self.lptr = c.get('list_ptr',self.at_end(b))
        addr = IFR+PAGE-20
        self.u.mem_write(addr,P32(c.get('size',20),c.get('version',0x300e),c.get('handle',HANDLE),0,c.get('callback',CB|1)))
        out = c.get('out',DEST)
        self.invoke('CollectStartResources',[c.get('iface',addr),c.get('add_pdo',PDO),out],st,blob,out,prime)
        need(self.trace == trace, 'unexpected DDI path: '+repr(self.trace))


def memory(base, length): return struct.pack('<BBHQI',3,1,0,base,length)

def irq(vector,level,affinity): return struct.pack('<BBHIII',2,1,0,level,vector,affinity)

def packet(descriptors): return struct.pack('<IIIHHI',1,0,0,1,1,len(descriptors))+b''.join(descriptors)

def mutate(b,at,fmt,value):
    v = bytearray(b); struct.pack_into('<'+fmt,v,at,value); return bytes(v)


def run(image,board):
    m = Thumb(image); count = Counter(); negatives = Counter(); cases = {}
    def tick(group,st):
        count[group] += 1
        if st: negatives[group] += 1
    def dec(b,st,expected=None,size=None,ptr=None,out=DEST):
        addr = m.at_end(b) if ptr is None else ptr; z = bytes(64) if st else expected
        m.invoke('DecodeTranslatedCopy',[addr,len(b) if size is None else size,out],st,z if out == DEST else None,out)
        tick('decode',st)
    def live(b,c,st,expected=None,trace=('info','enumerator','hardware_id'),prime=True):
        z = bytes(64) if st else expected
        m.collect(b,c,st,z if c.get('out',DEST) == DEST else None,list(trace),prime); tick('collect',st)
    src = [memory(*row) for row in board['memory']] + [irq(0x52,7,1), irq(0xc5,9,2)]
    def oracle(ds):
        fields = []; interrupt = []
        for b,n in board['memory']:
            fields.extend([b,0,n,ds.index(memory(b,n))])
        for i,d in enumerate(ds):
            if d[0] == 2:
                level,vector,affinity = struct.unpack_from('<III',d,4); interrupt.extend((vector,level,affinity,i))
        return P32(*fields,*interrupt)
    for ds in permutations(src):
        b = packet(ds); answer = oracle(ds)
        dec(b,SUCCESS,answer); live(b,{},SUCCESS,answer)
    b = packet(src); good = oracle(src); short_trace = ('info','enumerator'); cases['permutations_per_entry'] = 24
    # Raw bus metadata is not a device discriminator. Nor is a HAL vector a raw GSI.
    for v0,v1 in ((189,190),(190,189),(0x81234567,0x43),(1,0xfffffffd)):
        ds = src[:2]+[irq(v0,3,0x80000000),irq(v1,14,1)]; a = packet(ds); e = oracle(ds)
        dec(a,SUCCESS,e); live(a,{},SUCCESS,e)
    cases['translated_vector_pairs_extra'] = 4
    varied = mutate(mutate(b,4,'I',15),8,'I',26); dec(varied,SUCCESS,good)
    # Every proper prefix at a guard page must return without touching the missing bytes.
    for n in range(len(b)): dec(b[:n],INVALID)
    for extra in (b'\0',bytes(16),bytes(84)): dec(b+extra,INVALID)
    for n in (0,1,83,85,0xffffffff): dec(b,INVALID,size=n,ptr=0xffffffff)
    dec(b,INVALID,ptr=0); dec(b,BAD,ptr=0xfffffff0)
    # The byte-counted copy may be unaligned, unlike OS-owned OBJECTs.
    unaligned = DATA+1; m.u.mem_write(unaligned,b); dec(b,SUCCESS,good,ptr=unaligned)
    for o in (0,DEST+1,0xfffffff8): dec(b,INVALID,out=o)
    cases['truncated_copies'] = len(b)
    for offset in (0,16):
        for v in (0,2,3,5,84,0xffffffff):
            if v == 1 and offset == 0: continue
            a = mutate(b,offset,'I',v); dec(a,BAD); live(a,{},BAD)
    bad_descriptors = []
    for i,d in enumerate(src):
        for typ in range(256):
            if typ != d[0]: bad_descriptors.append((i,mutate(d,0,'B',typ)))
        for disp in (0,2,3,4,0xff): bad_descriptors.append((i,mutate(d,1,'B',disp)))
        for flag in (1,2,4,8,0x10,0x20,0x80,0x200,0x8000): bad_descriptors.append((i,mutate(d,2,'H',flag)))
        if i < 2:
            for val in (0,0x56000000,board['memory'][i][0]+4,board['memory'][1-i][0],0x100000000,0xffffffffffffffff):
                bad_descriptors.append((i,mutate(d,4,'Q',val)))
            for val in (0,1,0xffffff,0x1000001,0xffffffff): bad_descriptors.append((i,mutate(d,12,'I',val)))
        else:
            for val in (0,1,2,15,0x10000+7,0xffffffff): bad_descriptors.append((i,mutate(d,4,'I',val)))
            for val in (0,0xfffffffe,0xffffffff,0xc5 if i == 2 else 0x52): bad_descriptors.append((i,mutate(d,8,'I',val)))
            bad_descriptors.append((i,mutate(d,12,'I',0)))
    # Exhaustively reject unknown types in either slot through *both* independent public entry paths.
    for i,d in bad_descriptors:
        ds = list(src); ds[i] = d; a = packet(ds); dec(a,BAD); live(a,{},BAD)
    cases['mutated_descriptors_per_entry'] = len(bad_descriptors)
    for i,replacement in ((0,irq(0x91,8,1)), (2,src[0]), (1,src[0]), (3,src[2])):
        ds = list(src); ds[i] = replacement; a = packet(ds); dec(a,BAD); live(a,{},BAD)
    # Sequential live start attempts: check the last successful plan actually disappears.
    live(b,{},SUCCESS,good); live(b,{'info_status':FAILED},FAILED,trace=('info',),prime=False)
    for n in (0,4,8,16,19): live(b,{'size':n},INVALID,trace=())
    for k,v in (('version',0),('add_pdo',0),('iface',0),('iface',IFR+1),('iface',0xfffffff8),('handle',0),('callback',0),('out',0),('out',DEST+4)):
        live(b,{k:v},INVALID,trace=())
    for v in (0,0x12340200): live(b,{'pdo':v},NO_DEV,trace=('info',))
    for v in (0,DATA+1,0xfffffff0): live(b,{'list_ptr':v},BAD)
    # With no byte count, ensure neither a second full descriptor nor a variable tail is walked.
    for short in (P32(0),P32(2),P32(0xffffffff),b[:16]+P32(0),b[:16]+P32(5)):
        live(short,{},BAD)
    for what,path in [('info',('info',)),('enumerator',short_trace),('hardware_id',('info','enumerator','hardware_id'))]:
        for status,expected in ((TOO_SMALL,TOO_SMALL),(FAILED,FAILED),(0x103,FAILED)):
            live(b,{what+'_status':status},expected,trace=path)
    for text in ('ROOT\0','ACPI','ACPI\0x','ACPIx','\0CPI\0'):
        live(b,{'enumerator':utf16(text)},NO_DEV,trace=short_trace)
    for n in (0,9,12,513,0xffffffff): live(b,{'enumerator_bytes':n},NO_DEV,trace=short_trace)
    # Include the real two-ID ACPI form and casing; never trust compatible IDs, prefixes, or trailing junk.
    for payload in (multi(ID.lower()),multi(r'ACPI\VEN_MOCH&DEV_0016',ID),multi(ID,'OTHER'),multi('OTHER',ID),multi('X'*240,ID)):
        live(b,{'hardware_id':payload,'enumerator':utf16('acpi\0')},SUCCESS,good)
    for payload in (b'',b'\0',multi(),multi('ROOT\\MOCH0016'), multi('ACPI\\MOCH00160'),multi('MOCH0016'),
                    multi('ACPI\\MOCH0015'),utf16(ID),utf16(ID+'\0'),multi(ID)+utf16('x'),multi(ID)+b'\0\0',
                    utf16('\0'+ID+'\0\0'),utf16(ID+'\0hidden'),multi(r'ACPI\VEN_MOCH&DEV_0016')):
        live(b,{'hardware_id':payload},NO_DEV)
    for n in (1,3,513,514,0xffffffff): live(b,{'hardware_id_bytes':n},NO_DEV)
    # A claimed complete success must not borrow a terminator from a prior stack buffer.
    live(b,{'hardware_id':multi('ACPI',ID)},SUCCESS,good)
    live(b,{'enumerator':utf16('ACPI'),'enumerator_bytes':10},NO_DEV,trace=short_trace)
    live(b,{},SUCCESS,good)
    live(b,{'hardware_id':multi(ID)[:-2],'hardware_id_bytes':len(multi(ID))},NO_DEV)
    for other in ('\x1f','\x7f','\uffff','ABC DEF','X\uf101'):
        live(b,{'hardware_id':multi(ID,other)},NO_DEV)
    # A valid extended interface size cannot make this helper inspect beyond its callback prefix.
    live(b,{'size':0x200,'version':0x700a},SUCCESS,good)
    def span(r,slot,offset,n,st,expected=None,ptr=None,out=None):
        p = m.at_end(r) if ptr is None else ptr
        dst = OUT+PAGE-16 if out is None else out; value = bytes(16) if st else expected
        m.invoke('DescribeSpan',[p,slot,offset,n,dst],st,value if out is None else None,dst); tick('span',st)
    for i,(base,n) in enumerate(board['memory']):
        for offset,length in ((0,1),(0,n),(0,4),(n-4,4),(n-1,1),(1,17)):
            span(good,i,offset,length,SUCCESS,P32(base+offset,0,length,i))
        for offset,length in ((0,0),(n,1),(n-1,2),(1,n),(n,0),(0xffffffff,1),(1,0xffffffff),(0,0xffffffff)):
            span(good,i,offset,length,INVALID)
        for off,v in ((0,0),(4,1),(8,0),(8,n-1),(12,4),(12,0xffffffff)):
            span(mutate(good,16*i+off,'I',v),i,0,1,BAD)
        span(bytes(64),i,0,1,BAD)
    for at,val in ((16,0),(28,0),(32,0),(36,2),(40,0),(44,3),(44,5),(48,0x52),(52,15),(56,0),(60,4)):
        span(mutate(good,at,'I',val),0,0,1,BAD)
    span(good[:32]+good[48:]+good[32:48],0,0,1,BAD)
    for ds in permutations(src):
        span(oracle(ds),0,0,4,SUCCESS,P32(board['memory'][0][0],0,4,ds.index(src[0])))
    for v in (2,0xffffffff): span(good,v,0,1,INVALID)
    for v in (0,DATA+1,0xfffffff8): span(good,0,0,1,INVALID,ptr=v)
    for v in (0,DEST+4,0xfffffff8): span(good,0,0,1,INVALID,out=v)
    live(b,{},SUCCESS,good)
    m.invoke('ForgetStartResources',[DEST],None,bytes(64),prime=False); tick('forget',0)
    for addr in (0,DEST+4,0xfffffff8): m.invoke('ForgetStartResources',[addr],None,None); tick('forget',0)
    return {'calls':sum(count.values()),'non_success_returns':sum(negatives.values()),'by_function':dict(count),
            'negative_by_function':dict(negatives),'coverage':cases,'synthetic_assignments_only':True,
            'unicorn':uc.__version__,'system_emulation':False}
