#!/usr/bin/python3 -B
"""Run the linked ARM adapter registration path against a bounded PortCls caller model."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
from uuid import UUID

from unicorn import UC_HOOK_CODE, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

from compare import map_address, verified_artifact
from replay import Frozen, ROOT, SYS_SHA, require
from route_linked import OLD_MAP, OLD_MAP_SHA, TOPO, WAVE

REG = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
DATA, THUNKS, STACK = 0x1200000, 0x1400000, 0x1600000
RET = THUNKS + 0xff0
DRIVER, PDO, FDO, EXT, IRP = (DATA + i * 0x200 for i in range(1, 6))
RES, RAW, TRANSLATED, HW, TMP = (DATA + i * 0x200 for i in range(6, 11))
POOL = DATA + 0x8000
ADD = '?AddDevice@@YAJPAU_DRIVER_OBJECT@@PAU_DEVICE_OBJECT@@@Z'
START = '?StartDevice@@YAJPAU_DEVICE_OBJECT@@PAU_IRP@@PAUIResourceList@@@Z'
NAMES = ('Topology', 'Wave')
CLSID = {k: UUID(v) for k, v in zip(NAMES, ('b4c90a32-5791-11d0-86f9-00a0c911b544', 'cc9be57a-eb9e-42b4-94fc-0cad3dbce7fa'))}
IID = {k: UUID(v) for k, v in zip(NAMES, ('b4c90a31-5791-11d0-86f9-00a0c911b544', '0f9fc4d6-6061-4f3c-b1fc-075e35f7960a'))}
UNREG = UUID('16738177-e199-41f9-9a87-abb2a5432f21')
FAIL, NO_MEM, NO_INTERFACE = 0xc0000001, 0xc000009a, 0xc00002b9
TAG = int.from_bytes(b'MoAc', 'little')


class Run:
    def __init__(self, image, text, fault):
        self.d, self.u, self.fault = image, image.machine(), fault
        self.targets, self.ports, self.owned, self.allocs = {}, {}, {}, {}
        self.registrations, self.removals, self.links, self.descriptions = [], [], [], []
        self.depth = self.next_thunk = self.next_pool = self.nalloc = 0
        self.start = self.adapter = self.power = self.opened = self.closes = 0
        self.add = map_address(text, ADD, image, 'adapter.obj')
        self.expected_start = map_address(text, START, image, 'adapter.obj') | 1
        self.filters = dict(zip(NAMES, [map_address(text, sym, image) for sym in (TOPO, WAVE)]))
        self.vtables = {k: map_address(text, '??_7' + k + '@@6B@', image, 'stream.obj') for k in NAMES}
        self.u.mem_map(DATA, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        self.u.mem_map(STACK, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        self.u.mem_map(THUNKS, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.u.mem_write(THUNKS, b'\x70\x47' * 2048)
        self.u.mem_write(EXT, b'\xa5' * 0x110)
        self.w(EXT+0x100, 0)
        self.w(FDO+0x28, EXT)
        for table in image.pe.DIRECTORY_ENTRY_IMPORT:
            for imp in table.imports:
                self.w(imp.address, self.stub(imp.name.decode('ascii')))
        for name in ('MochaBoardOpen', 'MochaBoardClose', 'MochaBoardState'):
            address = map_address(text, name, image, 'board.obj')
            image.checked_rva(address, 2, executable=True)
            self.targets[address] = name
        self.table(RES, {9:'translated', 10:'raw'})
        for i, k in enumerate(NAMES):
            p = DATA + 0x2000 + i*0x400
            self.ports[k] = dict(p=p, q=p+0x100, refs=0, qi=0, mini=0, registered=False)
            self.table(p, {0:'query', 2:'release', 3:'init'})
            self.table(p+0x100, {2:'qrelease', 3:'remove'})
        self.u.hook_add(UC_HOOK_CODE, self.on_code)

    def r(self, p):
        return struct.unpack('<I', self.u.mem_read(p, 4))[0]

    def w(self, p, v):
        self.u.mem_write(p, struct.pack('<I', v))

    def stub(self, name):
        address = THUNKS + self.next_thunk * 4
        require(address < RET, 'too many fixture callbacks')
        self.next_thunk += 1
        self.targets[address] = name
        return address | 1

    def table(self, obj, methods):
        self.w(obj, obj+0x40)
        for slot, name in methods.items():
            self.w(obj+0x40+4*slot, self.stub(name))

    def on_code(self, u, address, size, user):
        if address in self.targets:
            u.emu_stop()

    def call(self, pc, *args):
        # A nested call is made only after emu_stop has returned to Python. Each
        # nested guest call has a separate stack; guest memory/refcounts persist.
        require(self.depth < 6, 'unexpected nested driver calls')
        prev = self.u.context_save()
        sp = STACK + 0xf000 - self.depth*0x2000
        self.depth += 1
        try:
            for reg, value in zip(REG, (*args, 0, 0, 0, 0)):
                self.u.reg_write(reg, value)
            for i, value in enumerate(args[4:]):
                self.w(sp+i*4, value)
            self.u.reg_write(UC_ARM_REG_SP, sp)
            self.u.reg_write(UC_ARM_REG_LR, RET | 1)
            for _ in range(256):
                self.u.emu_start(pc | 1, RET, count=20000)
                pc = self.u.reg_read(UC_ARM_REG_PC)
                if pc == RET:
                    return self.u.reg_read(REG[0])
                require(pc in self.targets, f'guest did not return at {pc:#x}')
                lr = self.u.reg_read(UC_ARM_REG_LR)
                sp0 = self.u.reg_read(UC_ARM_REG_SP)
                argv = [self.u.reg_read(i) for i in REG] + [self.r(sp0+i*4) for i in range(2)]
                result = self.api(self.targets[pc], *argv)
                self.u.reg_write(REG[0], result)
                pc = lr
            raise ValueError('driver exceeded callback budget')
        finally:
            self.depth -= 1
            self.u.context_restore(prev)

    def method(self, obj, index, *args):
        addr = self.r(self.r(obj) + 4*index)
        require(addr & 1, 'expected Thumb driver method')
        self.d.checked_rva(addr & ~1, 2, executable=True)
        return self.call(addr, obj, *args)

    def guid(self, p):
        return UUID(bytes_le=bytes(self.u.mem_read(p, 16)))

    def port(self, obj, field='p'):
        values = [(k,v) for k,v in self.ports.items() if v[field] == obj]
        require(len(values) == 1, f'wrong {field} object {obj:#x}')
        return values[0]

    def release(self, p):
        require(p['refs'] > 0, 'released a dead port')
        p['refs'] -= 1
        if not p['refs'] and p['mini']:
            require(self.method(p['mini'], 2) == 0, 'last miniport reference did not drop')
            p['mini'] = 0
        return p['refs']

    def inspect_mini(self, k, mini, port, adapter):
        require(self.r(mini) == self.vtables[k], 'wrong concrete miniport')
        for typ in (NAMES[1-NAMES.index(k)], k):
            self.u.mem_write(TMP, IID[typ].bytes_le)
            self.w(TMP+0x20, 0xdeadbeef)
            rc = self.method(mini, 0, TMP, TMP+0x20)
            expect = (0, mini) if typ == k else (NO_INTERFACE, 0)
            require((rc, self.r(TMP+0x20)) == expect, 'miniport QI identity mismatch')
        require(self.method(mini, 5, adapter, RES, port) == 0, 'miniport Init failed')
        self.w(TMP+0x20, 0)
        require(self.method(mini, 3, TMP+0x20) == 0 and self.r(TMP+0x20) == self.filters[k], 'wrong filter descriptor')
        self.descriptions.append(k)
        # Keep the successful QI reference until the fake port dies.

    def api(self, name, a, b, c, d, e, f):
        fault = self.fault
        if name == 'PcAddAdapterDevice':
            require((a,b,c,d,e) == (DRIVER,PDO,self.expected_start,2,0x104), 'wrong AddDevice registration')
            self.start = c
            return FAIL if fault == 'add' else 0
        if name in ('translated', 'raw'):
            require(a == RES, 'resource list identity changed')
            return TRANSLATED if name == 'translated' else RAW
        if name == 'MochaBoardOpen':
            require((a,b,c,self.r(d)) == (FDO,RAW,TRANSLATED,0), 'wrong board-open resources or output')
            if fault == 'board': return FAIL
            if fault != 'null-board':
                self.w(d, HW)
                self.opened += 1
            return 0
        if name == 'MochaBoardState':
            require((a,b) == (HW,0) and self.opened == 1 and not self.closes, 'expected STOP on disconnect')
            return 0
        if name == 'MochaBoardClose':
            require(a == HW and self.opened == 1 and not self.closes, 'wrong or repeated board close')
            self.closes += 1
            return 0
        if name == 'ExAllocatePoolWithTag':
            require(a == 0x200 and c == TAG and 0 < b <= 0x100, 'unexpected pool allocation')
            self.nalloc += 1
            if fault == 'alloc'+str(self.nalloc): return 0
            addr = POOL + self.next_pool * 0x100
            require(self.next_pool < 8, 'too many live allocations')
            self.next_pool += 1
            self.allocs[addr] = b
            self.u.mem_write(addr, b'\xad'*b)
            return addr
        if name == 'ExFreePoolWithTag':
            require(a in self.allocs and b == TAG, 'invalid free')
            self.u.mem_write(a, b'\xdd'*self.allocs.pop(a))
            return 0
        if name in ('KeInitializeMutex','KeInitializeSpinLock','KeWaitForSingleObject','KeReleaseMutex','KeAcquireSpinLockRaiseToDpc','KeReleaseSpinLock'):
            require(any(base <= a < base+size for base,size in self.allocs.items()), 'lock outside live object')
            return 0
        if name == 'RtlCompareMemory':
            require(c <= 16, 'unexpected GUID size')
            left, right = self.u.mem_read(a, c), self.u.mem_read(b, c)
            return next((i for i in range(c) if left[i] != right[i]), c)
        if name == 'PcRegisterAdapterPowerManagement':
            require(a in self.allocs and b == FDO and not self.power, 'wrong power adapter')
            self.adapter = a
            if fault == 'power': return FAIL
            self.method(a, 1)
            self.power = a
            return 0
        if name == 'PcUnregisterAdapterPowerManagement':
            require(a == FDO and self.power and not self.owned, 'invalid power rollback order')
            self.method(self.power, 2)
            self.power = 0
            return 0
        if name == 'PcNewPort':
            kinds = [k for k,v in CLSID.items() if v == self.guid(b)]
            require(len(kinds) == 1 and self.r(a) == 0, 'wrong port class or output')
            k, = kinds
            p = self.ports[k]
            require(not p['refs'] and self.power and list(self.owned) == list(NAMES[:NAMES.index(k)]), 'wrong port allocation order')
            if fault == 'new-'+k: return FAIL
            self.w(a, p['p'])
            p['refs'] = 1
            return 0
        if name == 'init':
            k, p = self.port(a)
            require((b,c,e,f) == (FDO,IRP,self.adapter,RES) and p['refs'] == 1, 'wrong IPort::Init arguments')
            if fault == 'init-'+k: return FAIL
            self.inspect_mini(k, d, a, e)
            p['mini'] = d
            return 0
        if name == 'PcRegisterSubdevice':
            k,p = self.port(c)
            # Read the complete reference string including its terminator.
            require(bytes(self.u.mem_read(b,2*(len(k)+1))) == (k+'\0').encode('utf-16le') and
                    a == FDO and p['mini'] and not p['registered'], 'wrong subdevice name or port')
            if fault == 'register-'+k: return FAIL
            p['registered'] = True
            p['refs'] += 1
            self.owned[k] = c
            self.registrations.append(k)
            return 0
        if name == 'PcRegisterPhysicalConnection':
            require(tuple(self.owned) == NAMES and (a,b,c,d,e) == (FDO,self.owned['Wave'],1,self.owned['Topology'],0),
                    'wrong FDO, direction, port identity or pin')
            self.links.append(('Wave',c,'Topology',e))
            return FAIL if fault == 'connect' else 0
        if name == 'query':
            k,p = self.port(a)
            require(self.guid(b) == UNREG and p['registered'] and not p['qi'], 'unexpected port QI')
            self.w(c, p['q'])
            p['qi'] = 1
            return 0
        if name == 'remove':
            k,p = self.port(a, 'q')
            require(p['qi'] == 1 and b == FDO and self.owned.pop(k) == c == p['p'], 'unregistered wrong object')
            p['registered'] = False
            self.removals.append(k)
            self.release(p)
            return 0
        if name == 'qrelease':
            _,p = self.port(a, 'q')
            require(p['qi'] == 1, 'unbalanced unregister reference')
            p['qi'] = 0
            return 0
        if name == 'release': return self.release(self.port(a)[1])
        raise ValueError('unmodelled external call: '+name)

    def check(self):
        fault = self.fault
        add = self.call(self.add, DRIVER, PDO)
        require(self.start == self.expected_start and add == (FAIL if fault == 'add' else 0), 'AddDevice result')
        if fault != 'add':
            rc = self.call(self.start, FDO, IRP, 0 if fault == 'no-resource' else RES)
            expected = {'ok':0,'no-resource':0xc0000182,'null-board':0xc0000186}.get(fault, NO_MEM if fault.startswith('alloc') else FAIL)
            require(rc == expected, f'{fault}: returned {rc:#x}, expected {expected:#x}')
        require(bytes(self.u.mem_read(EXT,0x100)) == b'\xa5'*0x100 and self.r(EXT+0x104) == 0xa5a5a5a5,
                'driver changed PortCls-owned extension or guard')
        if fault == 'ok':
            require(self.adapter and self.r(EXT+0x100) == self.power == self.adapter and self.descriptions == list(NAMES)
                    and self.registrations == list(NAMES) and not self.removals and len(self.links) == 1 and
                    self.closes == 0 and len(self.allocs) == 3 and all(p['refs'] == 1 and not p['qi'] for p in self.ports.values()),
                    'incomplete successful registration')
        else:
            expect_names = list(NAMES if fault == 'connect' else ('Topology',) if fault in ('alloc3','new-Wave','init-Wave','register-Wave') else ())
            require(self.registrations == expect_names and self.removals == expect_names[::-1] and len(self.links) == int(fault == 'connect'), 'wrong rollback sequence')
            require(self.closes == self.opened == int(fault not in ('add','no-resource','board','null-board')) and
                    self.r(EXT+0x100) == 0 and not self.allocs and not self.owned and self.power == 0 and
                    all(not p['refs'] and not p['qi'] and not p['mini'] for p in self.ports.values()), 'failure leaked state')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('build', type=Path, help='full unsigned driver build directory')
    b = ap.parse_args().build
    candidate, text, digest = verified_artifact(b/'unsigned/MochaAud.sys', b/'MochaAud.map', b/'build.json')
    manifest = json.loads((b/'build.json').read_text())['sources']
    for src in ['audio-windows/adapter.cpp', 'audio-windows/stream.cpp', 'audio-windows/endpoint.h']:
        require(manifest[src]['sha256'] == hashlib.sha256((ROOT/src).read_bytes()).hexdigest(), 'candidate registration source mismatch: '+src)
    raw = OLD_MAP.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == OLD_MAP_SHA, 'wrong map for signed baseline')
    cases = ('ok','add','no-resource','board','null-board','alloc1','power','alloc2','new-Topology','init-Topology','register-Topology',
             'alloc3','new-Wave','init-Wave','register-Wave','connect')
    for label, img, symbols, sha in [('signed',Frozen(),raw.decode('ascii').replace('\r\n','\n'),SYS_SHA), ('private',candidate,text,digest)]:
        for case in cases:
            try:
                Run(img, symbols, case).check()
            except Exception as exc:
                raise ValueError(f'{label}/{case}: {exc}') from exc
        print(f'{label} {sha}: {len(cases)} registration cases passed. Wave:1 -> Topology:0 on one FDO; connect failure removes Wave then Topology.')
    print('Actual ARM adapter and miniport methods; synthetic board, resource, PortCls and kernel boundaries. No Windows peer query, endpoint, stream or hardware observed.')


if __name__ == '__main__':
    main()
