"""Read the one boot-index LZX metadata resource using the already installed wimlib.
Compare raw directory records (including 100 ns times, SD IDs, tags and streams).
Only internal relocation pointers and arbitrary hardlink IDs are canonicalized;
the public wimlib path/ACL/stream inventory and hardlink groups are checked separately.
"""
import ctypes as c
import hashlib
import json
from pathlib import Path
import struct

from deploy_media import WIM_USR


def need(test, msg):
    if not test: raise ValueError('WIM metadata: '+msg)


def q(buf, i): return struct.unpack_from('<Q',buf,i)[0]
def h(buf): return hashlib.sha256(buf).hexdigest()


def resource(path):
    with path.open('rb') as f:
        header=f.read(208)
        need(header[:8]==b'MSWIM\0\0\0' and struct.unpack_from('<III',header,8)==(208,0x10d00,0x40082) and
             struct.unpack_from('<HHI',header,40)==(1,1,1) and struct.unpack_from('<I',header,120)[0]==1,'not the pinned single boot LZX format')
        flags_and_length,offset,total=struct.unpack_from('<QQQ',header,96)
        flags=flags_and_length>>56; length=flags_and_length&((1<<56)-1)
        need(flags==6 and 0<total<=32*1024*1024 and 0<length<=total,'unexpected compressed metadata resource')
        block=struct.unpack_from('<I',header,20)[0]; need(block==32768,'unexpected LZX chunk size')
        f.seek(offset); data=f.read(length); need(len(data)==length,'short resource')
    n=(total+block-1)//block; table=4*(n-1)
    bounds=(0,)+struct.unpack_from('<'+'I'*(n-1),data)+(len(data)-table,)
    lib=c.CDLL(str(WIM_USR/'lib/x86_64-linux-gnu/libwim.so.15'))
    lib.wimlib_create_decompressor.argtypes=[c.c_int,c.c_size_t,c.POINTER(c.c_void_p)]
    lib.wimlib_decompress.argtypes=[c.c_void_p,c.c_size_t,c.c_void_p,c.c_size_t,c.c_void_p]
    lib.wimlib_free_decompressor.argtypes=[c.c_void_p]
    decoder=c.c_void_p(); need(not lib.wimlib_create_decompressor(2,block,c.byref(decoder)),'LZX init')
    out=bytearray()
    try:
        for i,(a,b) in enumerate(zip(bounds,bounds[1:])):
            want=min(block,total-len(out)); need(0<=a<b<=length-table and b-a<=want,'invalid chunk offsets')
            raw=data[table+a:table+b]
            if len(raw)!=want:
                dst=c.create_string_buffer(want)
                need(not lib.wimlib_decompress(raw,len(raw),dst,want,decoder),'LZX chunk '+str(i)); raw=dst.raw
            out.extend(raw)
    finally: lib.wimlib_free_decompressor(decoder)
    need(len(out)==total,'uncompressed size mismatch'); return out


def records(path,public):
    buf=resource(path); size,count=struct.unpack_from('<II',buf,0); start=(size+7)&~7
    need(8+8*count<=size and start<len(buf),'security block'); sd=h(buf[:start]); records={}; spans=[]
    def one(i,parent,root=False):
        need(i%8==0 and start<=i<=len(buf)-104,'bad dentry offset'); length=q(buf,i); end=i+length
        need(104<=length and length%8==0 and end<=len(buf),'bad dentry length')
        attr=struct.unpack_from('<I',buf,i+8)[0]; child=q(buf,i+16)
        streams,short,name=struct.unpack_from('<HHH',buf,i+96)
        need(name%2==short%2==0 and i+102+name<=end,'bad name length')
        label=buf[i+102:i+102+name].decode('utf-16le')
        need((not label and root) or (not root and label and '/' not in label and label not in {'.','..'}),'bad name')
        full='/' if root else parent.rstrip('/')+'/'+label; key=full.lower()
        need(key not in records and key in public and public[key][0]==full and public[key][2]==attr,'path or attributes: '+full)
        # Alternate stream records follow the dentry; their padding, hash and names matter.
        for _ in range(streams):
            n=q(buf,end); need(n>=32 and n%8==0 and end+n<=len(buf),'bad stream size'); end+=n
        rec=bytearray(buf[i:end]); rec[16:24]=bytes(8)
        if not attr & 0x400: rec[88:96]=bytes(8) # exact group membership is compared by the public listing
        records[key]=rec; spans.append((i,end)); return end,child,full
    end,child,key=one(start,'',True)
    need(q(buf,end)==0,'root terminator'); spans.append((end,end+8))
    stack=[(child,key)] if child else []; seen=set()
    while stack:
        i,parent=stack.pop(); need(i not in seen,'directory loop'); seen.add(i)
        while q(buf,i):
            i,child,key=one(i,parent)
            if child: stack.append((child,key))
        spans.append((i,i+8))
    need(set(records)==set(public),'raw/public record roster mismatch')
    last=start
    for a,b in sorted(spans):
        need(a==last,'gap or overlap in metadata'); last=b
    need(last==len(buf),'trailing metadata'); return sd,records


def compare(base,candidate,bpub,apub,menu,added):
    bs,b=records(base,bpub); asd,a=records(candidate,apub)
    need(bs==asd,'security descriptor table changed')
    keep=sorted(set(b)-{menu}); mismatch=[k for k in keep if a[k]!=b[k]]
    need(not mismatch,'retained raw entries changed: '+str(mismatch[:8]))
    # The replaced PE may only change its unnamed content hash and three FILETIMEs.
    x=bytearray(a[menu]); y=bytearray(b[menu]); x[40:84]=y[40:84]
    need(x==y and set(a)==set(b)|{added},'unexpected replacement metadata/roster')
    name_hash=[(k,h(b[k])) for k in keep]
    return dict(raw_unchanged_entries=len(keep),retained_record_manifest_sha256=h(json.dumps(name_hash,separators=(',',':')).encode()),
                security_descriptor_table_sha256=bs,allowed_menu_fields=['unnamed data hash','creation, access and write FILETIME'],
                fields='serialized records incl names, attributes, security ID, tags, all streams and 100 ns FILETIMEs; physical offsets and hardlink ID numbers canonicalized; full path groups checked independently')
