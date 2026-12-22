#!/usr/bin/python3
"""Run the released ARMNT PE instructions under Unicorn, without booting Windows.

/usr/bin/python3 -B cpu-gpu-check/test_arm.py [build.json] [--json tests.json]
Only imported API contracts are modeled. No driver, GPU or physical core is exercised.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct

import pefile
import unicorn
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm_const as arm

PAGE = 0x1000
STACK, STUB, RAM, INPUT, OUTPUT = (i << 24 for i in (0x10, 0x11, 0x12, 0x13, 0x14))
RET = STUB + PAGE-4
R = [getattr(arm, 'UC_ARM_REG_R'+str(i)) for i in range(13)]
D = [getattr(arm, 'UC_ARM_REG_D'+str(i)) for i in range(8, 16)]
SP, LR, PC = arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR, arm.UC_ARM_REG_PC
RW, RX = UC_PROT_READ | UC_PROT_WRITE, UC_PROT_READ | UC_PROT_EXEC
U32 = lambda x: struct.pack('<I', x & 0xffffffff)


def check(ok, message):
    if not ok:
        raise AssertionError(message)


class Binary:
    def __init__(self, raw, meta):
        self.sha = hashlib.sha256(raw).hexdigest()
        check(self.sha == meta['sha256'] and len(raw) == meta['bytes'] and
              meta['reproducible_build_sha256'] == [self.sha]*2, 'Unbound executable/build receipt')
        with pefile.PE(data=raw) as pe:
            self.base = pe.OPTIONAL_HEADER.ImageBase
            self.size = pe.OPTIONAL_HEADER.SizeOfImage
            check((pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic, pe.OPTIONAL_HEADER.Subsystem,
                   pe.OPTIONAL_HEADER.AddressOfEntryPoint & 1) == (0x1c4, 0x10b, 3, 1), 'Wrong ARMNT/Thumb/CUI ABI')
            self.mem = pe.get_memory_mapped_image()
            self.sections = [(self.base+s.VirtualAddress, (s.Misc_VirtualSize+PAGE-1)&-PAGE,
                              UC_PROT_READ | (UC_PROT_WRITE if s.Characteristics & 0x80000000 else 0) |
                              (UC_PROT_EXEC if s.Characteristics & 0x20000000 else 0)) for s in pe.sections]
            self.imports = [(s.name.decode('ascii'), s.address) for d in pe.DIRECTORY_ENTRY_IMPORT for s in d.imports]
            self.symbols = {n:self.base+int(v, 0) for n,v in meta['symbols_rva'].items()}
            for n, va in self.symbols.items():
                check(not va & 1 and any(b <= va < b+length and prot & UC_PROT_EXEC
                      for b,length,prot in self.sections), 'Symbol not in executable section: '+n)


class Machine:
    def __init__(self, binary):
        self.b = binary
        u = self.u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        u.reg_write(arm.UC_ARM_REG_FPEXC, 1 << 30)
        u.mem_map(binary.base, binary.size, UC_PROT_READ)
        u.mem_write(binary.base, binary.mem)
        for addr, n, prot in binary.sections:
            u.mem_protect(addr, n, prot)
        u.mem_map(STACK, PAGE*8, RW); u.mem_map(RAM, PAGE*16, RW)
        u.mem_map(STUB, PAGE, RX); u.mem_write(STUB, b'\x70\x47'*(PAGE//2))  # Thumb bx lr
        self.funcs, self.stubs, self.names = {}, {}, {}
        self.next = RAM
        self.lines = []
        for name, iat in binary.imports:
            u.mem_write(iat, U32(self.address(name)))
        u.hook_add(UC_HOOK_CODE, self.dispatch, begin=STUB, end=RET-2)
        self.api('memset', 3, self.memset)
        self.api('_vsnprintf', 4, self.format)
        self.api('GetStdHandle', 1, lambda kind: 0xabc if kind == 0xfffffff5 else 0)
        self.api('WriteFile', 5, self.write_file)
        self.api('WideCharToMultiByte', 8, self.to_utf8)

    def read(self, addr, n): return bytes(self.u.mem_read(addr, n))
    def write(self, addr, data): self.u.mem_write(addr, bytes(data))
    def word(self, addr): return int.from_bytes(self.read(addr, 4), 'little')
    def setword(self, addr, value): self.write(addr, U32(value))

    def alloc(self, size, contents=b''):
        self.next = (self.next+7)&-8; addr = self.next; self.next += size
        check(len(contents) <= size and self.next <= RAM+16*PAGE, 'Mock arena exhausted')
        self.write(addr, contents+bytes(size-len(contents))); return addr

    def string(self, addr, wide=False):
        step = 2 if wide else 1
        for n in range(2048):
            if self.read(addr+n*step, step) == bytes(step):
                return self.read(addr,n*step).decode('utf-16-le' if wide else 'utf-8')
        raise AssertionError('Unterminated fixture string')

    def address(self, name):
        if name not in self.stubs:
            at = STUB + 2*len(self.stubs); check(at < RET, 'Too many stubs')
            self.names[at] = name; self.stubs[name] = at|1
        return self.stubs[name]

    def api(self, name, argc, fn):
        self.funcs[name] = (argc, fn); return self.address(name)

    def dispatch(self, uc, pc, _size, _user):
        name = self.names.get(pc)
        check(name in self.funcs, f'Unexpected call at {pc:#x}: {name}')
        argc, fn = self.funcs[name]; sp = uc.reg_read(SP)
        check(sp % 8 == 0, 'Unaligned stack at API entry: '+name)
        args = [uc.reg_read(R[i]) if i<4 else self.word(sp+4*(i-4)) for i in range(argc)]
        value = fn(*args)
        # All delivered API fixtures return a 32-bit value or void, no synthetic nonvolatile state.
        if value is not None: uc.reg_write(R[0], value & 0xffffffff)

    def memset(self, dst, value, n):
        check(n < 1048576, 'Unbounded memset'); self.write(dst, bytes([value & 255])*n); return dst

    def format(self, dst, size, fmt, va):
        it = iter(range(100))
        def convert(m):
            v = self.word(va+next(it)*4); typ=m[2]
            if typ == 's': v=self.string(v)
            if typ == 'd' and v & 0x80000000: v-=1 << 32
            return ('%'+m[1]+typ) % v
        result = re.sub(r'%([0-9]*)(?:l)?([sduxX])', convert, self.string(fmt)).encode()
        check(len(result)<size, 'Simulated report buffer truncated'); self.write(dst, result+b'\0'); return len(result)

    def write_file(self, handle, buf, size, written, overlapped):
        check(handle == 0xabc and overlapped == 0, 'WriteFile target is not synchronous stdout')
        line=self.read(buf, size).decode(); check(line.endswith('\r\n'), 'Missing report CRLF')
        self.lines.append(line[:-2]); self.setword(written, size); return 1

    def to_utf8(self, cp, flags, ptr, length, out, size, default, used):
        check((cp,flags,length,default,used) == (65001,0,0xffffffff,0,0), 'Unexpected UTF-8 conversion')
        raw=self.string(ptr,True).encode()+b'\0'; check(len(raw)<=size, 'Conversion buffer too small')
        self.write(out, raw); return len(raw)

    def call(self, name, *args):
        u = self.u; sp = STACK + 8*PAGE
        preserved = {reg: 0x13254700+i*0x10001 for i,reg in enumerate(R[4:12])}
        preserved.update({reg:0x415170139608febe + i for i,reg in enumerate(D)})
        for reg, v in preserved.items(): u.reg_write(reg,v)
        for i in range(4): u.reg_write(R[i], args[i] if i<len(args) else 0)
        u.reg_write(SP,sp); u.reg_write(LR,RET|1)
        u.emu_start(self.b.symbols[name]|1, RET, count=400000)
        check(u.reg_read(PC)==RET and u.reg_read(SP)==sp and u.reg_read(arm.UC_ARM_REG_CPSR)&32,
              name+': did not return via Thumb LR with restored SP')
        check(all(u.reg_read(reg)==v for reg,v in preserved.items()), name+': nonvolatile register corrupted')
        return u.reg_read(R[0])


def gicc(uid, flags=1, size=76):
    b = bytearray(size); b[:2] = bytes([11, size]); struct.pack_into('<III',b,8,uid,flags,1)
    struct.pack_into('<II', b, 24, 0x8000+uid*0x100, 0xaa); return bytes(b)


def apic(*entries):
    b=bytearray(44)+b''.join(entries); b[:4]=b'APIC'; struct.pack_into('<I',b,4,len(b))
    b[8]=5; b[9]=(-sum(b))&255; return bytes(b)


def tile(pitch=16):
    rows=[]
    for y in range(4):
        line=b''.join((b'\xff\0\0\xff' if max(x,y)<2 else b'\0\0\xff\xff') for x in range(4))
        rows.append(line)
    return (bytes([0x72])*(pitch-16)).join(rows)


def logic(binary):
    m=Machine(binary); u=m.u; u.mem_map(INPUT,PAGE,UC_PROT_READ); u.mem_map(OUTPUT,PAGE,RW)
    tests=[]; size=8+32*20; dst=OUTPUT+PAGE-size
    def one(label, name, want, *args):
        got=m.call(name,*args); check(got==want,f'{label}: expected {want}, got {got}'); tests.append(label)
    def buf(raw):
        check(len(raw)<=PAGE,'Fixture larger than guard page'); at=INPUT+PAGE-len(raw); m.write(at,raw); return at
    def table(label, raw, valid, length=None, null=False, no_out=False):
        at=buf(raw); m.write(OUTPUT,b'\x9b'*PAGE)
        one(label,'madt_parse',int(valid is not None),0 if null else at,len(raw) if length is None else length,0 if no_out else dst)
        check(m.read(OUTPUT,dst-OUTPUT)==b'\x9b'*(dst-OUTPUT),label+': output underwrite')
        if valid is not None:
            want = U32(len(valid))+U32(sum(f & 1 for _,f in valid))
            want+=b''.join(struct.pack('<5I',uid,f,1,0x8000+uid*0x100,0xaa) for uid,f in valid)
            check(m.read(dst,len(want))==want,label+': decoded GICC fields mismatch')
    table('madt-empty',apic(),[]); table('madt-min-gicc76',apic(gicc(3)),[(3,1)])
    table('madt-unknown-types-extended-record',apic(b'\x44\x03x',gicc(2,3,80),b'\x01\x02',gicc(4,2)),[(2,3),(4,2)])
    table('madt-exactly-32',apic(*(gicc(i) for i in range(32))),[(i,1) for i in range(32)])
    table('madt-33-rejected',apic(*(gicc(i) for i in range(33))),None)
    table('madt-duplicate-uid',apic(gicc(1),gicc(1)),None)
    for n in (40,75): table('madt-short-gicc-'+str(n),apic(gicc(0,1,n)),None)
    table('madt-trailing-1',apic(b'\x01'),None)
    for n in (0,1,3): table('madt-bad-sub-length-'+str(n),apic(bytes([1,n])),None)
    base=apic(gicc(0)); bad=bytearray(base); bad[10]^=0x80
    table('madt-checksum',bad,None); table('madt-null-input',base,None,null=True)
    table('madt-null-output',base,None,no_out=True); table('madt-wrong-length',base,None,len(base)-1)
    table('madt-oversize',base,None,1048577); table('madt-short-header',base[:43],None)
    bad=bytearray(base); bad[:4]=b'PICA'; table('madt-wrong-signature',bad,None)
    for vendor,flags,w in ((0x10de,0,1),(0x10de,1,0),(0x10de,2,0),(0x10de,3,0),(0x1414,0,0),(0,0,0),(0x10010de,0,0)):
        one(f'nvidia-{vendor:x}-flags{flags}', 'local_nvidia',w,vendor,flags)
    for pitch in (16,17,32,1001): one(f'pixels-pitch-{pitch}','pixels_match',1,buf(tile(pitch)),pitch)
    for idx in range(64):
        bad=bytearray(tile()); bad[idx]^=1; one('pixels-altered-byte-'+str(idx),'pixels_match',0,buf(bad),16)
    for label, data, pitch in [('clear-only',b'\0\0\xff\xff'*16,16),('uniform-red',b'\xff\0\0\xff'*16,16),
                              ('short-pitch',b'',15),('excessive-pitch',b'',1048577)]:
        one('pixels-'+label,'pixels_match',0,buf(data),pitch)
    one('pixels-null','pixels_match',0,0,16)
    return tests


def cpu(binary):
    from test_cpu import scenarios
    return scenarios(binary,Machine,apic,gicc,check)


def verify(raw, meta):
    from test_display import scenarios
    binary=Binary(raw,meta)
    return dict(exe_sha256=binary.sha, unicorn=unicorn.__version__, pefile=pefile.__version__,
                environment='Cortex-A15 Thumb-2 instructions in released PE; Win32 and COM APIs are in-memory fixtures, not Windows or hardware.',
                abi='Thumb return; 8-byte aligned API stack; SP, R4-R11 and D8-D15 nonvolatile canaries',
                pure_logic_cases=logic(binary), cpu_api_cases=cpu(binary), display_api_cases=scenarios(binary, Machine, tile, check))


if __name__ == '__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('build', nargs='?',type=Path,default=Path(__file__).resolve().parents[1]/'build/windows-cpu-gpu-15035-r6/check-v2/build.json')
    ap.add_argument('--json',type=Path); args=ap.parse_args(); info=json.loads(args.build.read_bytes())
    report=verify(args.build.with_name(info['executable']).read_bytes(),info)
    if args.json: args.json.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8')
    print({k:len(v) for k,v in report.items() if k.endswith('_cases')},report['exe_sha256'])
