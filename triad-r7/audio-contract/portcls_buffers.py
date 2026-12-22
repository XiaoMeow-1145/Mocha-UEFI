#!/usr/bin/python3 -B
"""Run the December 9 PortCls GET handlers into the signed WaveRT miniport, offline."""
import json
import runpy
import struct
import sys
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import UUID

sys.dont_write_bytecode = True
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm_const import UC_ARM_REG_LR
from registration import DATA, HW, REG
from replay import DriverImage, ROOT, SYS_SHA, require
from route_linked import OLD_MAP, OLD_MAP_SHA
from wavert_buffers import BAD_SIZE, BufferRun, COMMON, FMT, INVALID, MDL

TRI = ROOT / 'triad-r7'
IMAGE_SHA = '95a10beb0191a88a612728b3847c22c90784f9a116efc8ad4de3fa10cf305d89'
WIM_SHA = '2c1094ebb5de29f41d0a6f1c9472d25c914c5819ba89236897bf7b7aab768100'
PORT = 'Windows/System32/drivers/portcls.sys'
BOARD = 'MochaTriad/Drivers/Audio/MochaAud.sys'
PORT_SHA = 'da9a74834684aadd9e46b575cf4364278fb8b151b8cd87db529407cfbd4297ae'
RT = UUID('a855a48c-2f78-4729-9051-1968746b9eef')
IIDS = ('000ac9ab-faab-4f3d-9455-6ff8306a74a0', '23759128-96f1-423b-ab4d-81635bcf8ca1')
IRP, STACK_LOC, FILE, KSOBJ, PIN, REQUEST, RESULT, PROCESS, PARTIAL, TEMP_MDL = (
    DATA + n * 0x100 for n in range(0x40, 0x4a))
POOL_VA, USER_VA = 0x2100000, 0x2500000  # opaque modeled mapping tokens, never dereferenced


def field_images():
    media = runpy.run_path(str(ROOT / 'windows-desktop/touch-pe/media.py'))
    link = json.loads((TRI / '2026-12-09-audio-live-1-field.json').read_bytes())['same_session']
    boot = TRI / link['boot_receipt']
    require(media['sha'](boot) == link['boot_receipt_sha256'], 'boot receipt')
    host = json.loads(boot.read_bytes())['host_image']
    audit, image = TRI / host['media_audit'], TRI / host['path']
    require(media['sha'](audit) == host['media_audit_sha256'], 'media audit')
    report = json.loads(audit.read_bytes())
    require(media['sha'](image) == link['host_image_sha256'] == host['sha256'] == report['sha256'] == IMAGE_SHA,
            'packed image hash')
    with TemporaryDirectory() as tmp:
        wim = Path(tmp) / 'field.wim'
        media['copy_wim'](media['fat_volume'](image, report['layout']['disk_offset']), wim)
        require(media['sha'](wim) == link['wim_sha256'] == report['wim_sha256'] == WIM_SHA, 'field WIM hash')
        index = media['wim_index'](wim)
        members = [media['wim_file'](wim, name) for name in (PORT, BOARD)]
    require([sha256(b).hexdigest() for b in members] == [PORT_SHA, SYS_SHA], 'field member identity')
    return index, *[DriverImage(b) for b in members]


def get_handlers(port):
    # WDK ks.h KSPROPERTY_SET / KSPROPERTY_ITEM and ksmedia.h KSPROPSETID_RtAudio.
    base = port.base
    guid, count, items, fast_count, fast_table = port.words(base + 0x1923c, 5)
    require(port.guid(guid) == RT and (count, fast_count, fast_table) == (8, 0, 0), 'RtAudio property set')
    handlers = {}
    for i, (prop, width) in enumerate(((1, 32), (5, 40))):
        ident, get, min_prop, min_out, set_ = port.words(items + 40*i, 5)
        require((ident, get-base, min_prop, min_out, set_) == (prop, 0x20da1, width, 12, 0), 'GET table')
        handlers[prop] = get
    return handlers


class PortRun(BufferRun):
    def __init__(self, board, symbols, port):
        super().__init__(board, symbols)
        self.port = port
        self.u.mem_map(port.base, port.pe.OPTIONAL_HEADER.SizeOfImage, UC_PROT_READ)
        self.u.mem_write(port.base, port.image)
        for sec in port.pe.sections:
            size = (max(sec.Misc_VirtualSize, sec.SizeOfRawData) + 4095) & ~4095
            flags = sec.Characteristics
            perms = UC_PROT_READ | (UC_PROT_WRITE if flags & 0x80000000 else 0) | (UC_PROT_EXEC if flags & 0x20000000 else 0)
            if size:
                self.u.mem_protect(port.base + sec.VirtualAddress, size, perms)
        for dll in port.pe.DIRECTORY_ENTRY_IMPORT:
            for imp in dll.imports:
                self.w(imp.address, self.stub('Port.' + imp.name.decode()))
        # Real helper at RVA 0x28b0 walks IRP -> current stack -> file -> KS context -> pin.
        for ptr, off, next_ in ((IRP, 0x60, STACK_LOC), (STACK_LOC, 0x1c, FILE), (FILE, 0xc, KSOBJ), (KSOBJ, 4, PIN)):
            self.w(ptr+off, next_)
        self.w(PIN+0xcc, FMT)  # same full KSDATAFORMAT_WAVEFORMATEXTENSIBLE used for NewStream
        for iid, pin_off in zip(IIDS, (0xb4, 0xb8)):
            self.u.mem_write(REQUEST, UUID(iid).bytes_le)
            require(self.method(self.stream, 0, REQUEST, RESULT) == 0 and self.r(RESULT) == self.stream, 'signed stream QI')
            self.w(PIN+pin_off, self.r(RESULT))
        self.dispatch = {}
        for slot, rva, caller in ((6, 0x2650, 0x20f8e), (11, 0x26a0, 0x2170c)):
            entry = self.r(self.r(self.stream) + 4*slot) & ~1
            require(entry == board.base+rva, 'signed miniport slot identity')
            self.dispatch[entry] = (slot, caller)
            self.u.hook_add(UC_HOOK_CODE, self.observe, begin=entry, end=entry)
        self.calls, self.maps = [], []

    def observe(self, u, pc, size, user):
        slot, caller = self.dispatch[pc]
        this, arg1, arg2, _ = (u.reg_read(r) for r in REG)
        require(u.reg_read(UC_ARM_REG_LR) == self.port.base+caller+3 and this == self.stream, 'PortCls caller/this')
        self.calls.append((slot, arg1 if slot == 6 else arg2, None if slot == 6 else arg1))

    def api(self, name, a, b, c, d, e, f):
        if not name.startswith('Port.'):
            return super().api(name, a, b, c, d, e, f)
        name = name[5:]
        if name == 'WppAutoLogTrace':
            # The loaded image calls the recorder even with a null log context.
            # Its diagnostic result does not supply a buffer or a mapping.
            levels = {0x19: 5, 0x1f: 4, 0x20: 4, 0x21: 2}
            require(e in levels and (a, b, c, d) == (0, levels[e], 6, self.port.base + 0x15730),
                    'unexpected PortCls recorder event')
            return 0
        if name == 'ObReferenceObjectByHandle':
            require((a,b,c,d,e,f) == (0xffffffff,0,0,0,PIN+0x60,0), 'process reference')
            self.w(e, PROCESS)
        elif name == 'IoGetCurrentProcess':
            return PROCESS
        elif name == 'ObfDereferenceObject':
            require(a == PROCESS, 'process reference release')
        elif name == 'MmMapLockedPagesSpecifyCache':
            # Polling builds a double mapping of the same ring. Notification uses one mapping.
            expected = [(MDL,0)] if self.notified else [(TEMP_MDL,0), (MDL,USER_VA), (PARTIAL,USER_VA+self.want_bytes)]
            require((a,b,c,d,e,f) == (expected[len(self.maps)][0],1,0,expected[len(self.maps)][1],0,0x40000010), 'page map')
            self.maps.append(a)
            return d or USER_VA
        elif name == 'MmAreMdlPagesCached':
            require(a == MDL, 'cache query')
            return 0  # model the board's noncached return
        elif name == 'IoAllocateMdl':
            require((c,d,e) == (0,0,0) and (a,b) in ((COMMON,self.want_bytes),(POOL_VA,self.want_bytes*2)), 'poll MDL')
            return PARTIAL if a == COMMON else TEMP_MDL
        elif name == 'IoBuildPartialMdl':
            require((a,b,c,d) == (MDL,PARTIAL,COMMON,self.want_bytes), 'partial MDL')
        elif name == 'ExAllocatePoolWithTag':
            require((a,b,c) == (0x200,2*self.want_bytes,0x74526350), 'double mapping reservation')
            return POOL_VA
        elif name == 'MmBuildMdlForNonPagedPool' or name == 'IoFreeMdl':
            require(a == TEMP_MDL, 'temporary MDL')
        elif name == 'MmUnmapLockedPages':
            require((a,b) == (USER_VA,TEMP_MDL), 'temporary map release')
        elif name == 'ExFreePoolWithTag':
            require((a,b) == (POOL_VA,0x74526350), 'pool release')
        elif name in ('KfRaiseIrql','KfLowerIrql'):
            require(a == int(name == 'KfRaiseIrql'), 'mapping IRQL')
        else:
            raise ValueError('unexpected PortCls import: ' + name)
        return 0

    def request(self, handler, n, periods, forwarded, size, status):
        self.notified = periods is not None
        prop = 5 if self.notified else 1
        # BaseAddress=NULL, Flags=GET. KSIDENTIFIER's 8-byte alignment pads the notification input to 40.
        request = RT.bytes_le + struct.pack('<4I', prop, 1, 0, n)
        if self.notified:
            request += struct.pack('<2I', periods, 0)
        self.u.mem_write(REQUEST, request)
        self.u.mem_write(RESULT-4, b'\xac' * 20)
        self.want_bytes, self.want_pages = size, (size+4095) & ~4095
        result = self.call(handler, IRP, REQUEST, RESULT)
        require(result == status, f'{n}/{periods}: returned {result:#x}, expected {status:#x}')
        require(self.calls == ([] if forwarded is None else [(11 if self.notified else 6, forwarded, periods)]), 'forwarded arguments')
        require(self.r(RESULT-4) == self.r(RESULT+12) == 0xacacacac, 'KS result canaries')
        if not status:
            require((self.r(RESULT),self.r(RESULT+4),self.r(RESULT+8)) == (USER_VA,size,1) and self.mdl_built == MDL,
                    'KS result or live DMA MDL')
            require(self.r(PIN+0x5c) == self.r(HW+0x9c) == size and len(self.maps) == (1 if self.notified else 3), 'ring size/mappings')
            bank = self.r(HW+0xa0)
            self.free(periods, size)
        else:
            require(not self.maps and not self.trace, 'unexpected HAL request or page mapping on failure')
            bank = None
        self.empty()
        return (prop, n, periods, self.calls, f'{result:#010x}', size if not result else None, bank)


def main():
    index, port, board = field_images()
    handlers = get_handlers(port)
    raw_map = OLD_MAP.read_bytes()
    require(sha256(raw_map).hexdigest() == OLD_MAP_SHA, 'signed link map')
    symbols = raw_map.decode('ascii').replace('\r\n', '\n')
    cases = [(1920,2,1920,1920,0), (3840,2,3840,3840,0), (1920,None,4096,4096,0), (3840,None,4096,4096,0),
             (1920,1,1920,1920,0), (384,2,384,384,0), (1936,2,1936,1920,0), (1936,3,None,0,INVALID),
             (1920,0,None,0,INVALID), (1919,2,None,0,INVALID), (0,2,None,0,INVALID), (380,2,380,0,BAD_SIZE)]
    print(f"Field WIM {WIM_SHA} index {index['index']} {index['architecture']} {index['build']}")
    print(f'{PORT} {PORT_SHA}\n{BOARD} {SYS_SHA}')
    print('RtAudio table RVA 0x1923c: GET 1/5 -> 0x20da0, MinProperty 32/40, MinData 12')
    print('property | input bytes | notifications | observed (slot, bytes, count) | NTSTATUS | KS actual bytes | board period bytes')
    for n, periods, forwarded, size, status in cases:
        run = PortRun(board, symbols, port)
        row = run.request(handlers[1 if periods is None else 5], n, periods, forwarded, size, status)
        print(' | '.join(map(str, row)))
    print('Offline ARM handler and signed allocator. Existing-stream KS context, OS/HAL allocations and mappings are modeled.')


if __name__ == '__main__':
    main()
