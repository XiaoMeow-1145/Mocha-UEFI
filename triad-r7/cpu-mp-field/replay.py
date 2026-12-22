#!/usr/bin/python3
"""Offline AArch32 replay of the packed Mocha pre-EBS query and Windows dispatch site."""
import argparse
import hashlib
import json
import mmap
import stat
import struct
from pathlib import Path
from uuid import UUID

import unicorn as uc
from unicorn import arm_const as arm

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'build/windows-triad-r7/ram-passive-cpu-mp-channel-1'
IMAGE = 'mocha-triad-passive-cpu-mp-channel-1.img'
GPT_HASH = '921cb4285da38cf6bdad9a8b0ab318cfd95810f3a42862e7bbbfa1242352e06a'  # Passive audio-channel control
GOP = UUID('9042a9de-23dc-4a38-96fb-7aded080516a').bytes_le
MP = UUID('3fdda605-a76e-4f46-ad29-12f4531b3d08').bytes_le
NAMES = {GOP: 'GOP', MP: 'MP'}
NF, DEVICE, OOR = 0x8000000e, 0x80000007, 0x80000009
RAM, STACK, TOP, CODE = 0x10000000, 0x11000000, 0x11020000, 0x12000000
GD, SCRATCH, MPID, VTABLE = (RAM + x for x in (0x100, 0x500, 0x600, 0x680))
BLK, DISK, FILE, LOADED, LOADED_INFO = (RAM + x for x in (0x800, 0x900, 0x940, 0xa00, 0xa80))
GOP_OPAQUE = 0xdead4000  # Deliberately unmapped, even for reads.
REG = [getattr(arm, 'UC_ARM_REG_R%d' % i) for i in range(13)]
SP, LR, PC = arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR, arm.UC_ARM_REG_PC
CASES = ('gop_only', 'no_protocols', 'synthetic_mp', 'mp_count_error', 'mp_info_error',
         'mp_without_gop', 'mp_null', 'text_allocation_error')
ROWS = ((0x12345678000000ab, 4, 2, 19, 0), (0x12345678000000bc, 7, 2, 20, 0),
        (0x12345678000000cd, 6, 2, 21, 1))


def need(ok, message):
    if not ok:
        raise ValueError(message)


def regular(path):
    p = Path(path)
    need(stat.S_ISREG(p.lstat().st_mode), 'Expected a regular host file: ' + str(p))
    return p


def hx(v):
    return '0x%08x' % v


class Packed:
    def __init__(self, image, nm):
        image, nm = regular(image), regular(nm)
        nm_bytes = nm.read_bytes()
        self.map_hash = hashlib.sha256(nm_bytes).hexdigest()
        self.symbols = {}
        for line in nm_bytes.decode('ascii').splitlines():
            fields = line.split()
            if len(fields) == 3:
                address, _, name = fields
                self.symbols.setdefault(name, []).append(int(address, 16))
        self.base, self.lo, self.hi, self.end = map(self.sym, ('_start', 'diagnostic_media', 'diagnostic_media_end', '_end'))
        with image.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as blob:
            self.digest = hashlib.sha256(blob).hexdigest()
            page, = struct.unpack_from('<I', blob, 36)
            size, = struct.unpack_from('<I', blob, 8)
            need(blob[:8] == b'ANDROID!' and page == 2048 and self.base < self.lo < self.hi < self.end
                 and self.hi - self.lo == 256 << 20 and not (self.base | self.lo | self.hi) % 4096
                 and page + size <= len(blob) and size > self.end - self.base, 'Unexpected Android image geometry')
            lo, hi = page + self.lo - self.base, page + self.hi - self.base
            need(blob[lo + 512:lo + 520] == b'EFI PART' and blob[page+self.end-self.base:page+self.end-self.base+4]
                 == b'\xd0\x0d\xfe\xed', 'Map does not locate embedded GPT and appended FDT')
            with memoryview(blob)[lo:hi] as disk:
                self.gpt_hash = hashlib.sha256(disk).hexdigest()
            need(self.gpt_hash == GPT_HASH, 'Embedded GPT is not the frozen Windows control')
            self.head = blob[page:lo]
            self.tail = blob[hi:page+self.end-self.base]
        self.disk_offset = lo

    def sym(self, name):
        values = self.symbols.get(name, ())
        need(len(values) == 1, 'Missing or ambiguous linked symbol: ' + name)
        return values[0]

    def calls(self, name):
        start = self.sym(name)
        end = min(a for entries in self.symbols.values() for a in entries if a > start)
        code = self.head[start-self.base:end-self.base]
        need(start % 4 == len(code) % 4 == 0 and code, 'Not an A32 firmware caller: ' + name)
        for i, (w,) in enumerate(struct.iter_unpack('<I', code)):
            if w >> 24 == 0xeb:  # A32 unconditional BL, signed imm24 words relative to PC+8
                site = start + 4*i
                yield site, (site+8 + 4*((w & 0x7fffff) - (w & 0x800000))) & 0xffffffff

    def one_call(self, caller, target):
        sites = [site for site, dst in self.calls(caller) if dst == self.sym(target)]
        need(len(sites) == 1, 'Expected one linked call: ' + caller + ' -> ' + target)
        return sites[0]


class Machine:
    def __init__(self, p, mode):
        self.p, self.mode = p, mode
        m = self.m = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        m.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        self.s, self.r = p.sym, m.reg_read
        for addr, length, perms in [(p.base, len(p.head), uc.UC_PROT_ALL),
                                    (p.hi, (len(p.tail)+4095) & -4096, uc.UC_PROT_ALL),
                                    (RAM, 0x10000, uc.UC_PROT_READ | uc.UC_PROT_WRITE),
                                    (STACK, TOP-STACK, uc.UC_PROT_READ | uc.UC_PROT_WRITE),
                                    (CODE, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)]:
            m.mem_map(addr, length, perms)
        need(all(hi < p.lo or lo >= p.hi for lo, hi, _ in m.mem_regions()), 'Embedded GPT mapped in guest')
        m.mem_write(p.base, p.head); m.mem_write(p.hi, p.tail)
        bss, end = self.s('__bss_start'), self.s('__bss_end')
        need(p.hi <= bss <= end <= p.end, 'Unexpected BSS')
        m.mem_write(bss, bytes(end-bss))
        m.mem_write(CODE, bytes.fromhex('1eff2fe1') * 1024)  # Private A32 BX LR stubs
        m.mem_write(MPID, MP)
        self.put(VTABLE, *(CODE+4*i for i in range(1, 8)))
        self.put(BLK+0x48, 3)  # udevice.seq_ for the modeled RAM blkmap device
        self.put(LOADED_INFO+12, DISK); self.put(DISK+20, BLK)
        self.allocations, self.heap = {}, RAM + 0x2000
        self.pending, self.return_sites, self.stopped = {}, set(), False
        self.inventory_active, self.console_alloc_fail = False, False
        self.methods, self.lookups, self.text, self.events, self.query_rc = [], [], [], [], None
        self.delay_us, self.syncs = 0, []
        self.m.reg_write(REG[9], GD)
        self.hook(CODE, self.stop)
        self.hook(self.s('calloc'), self.calloc, True)
        self.hook(self.s('malloc'), self.malloc, True)
        self.hook(self.s('free'), self.free, True)
        self.hook(self.s('efi_allocate_pool'), self.allocate_pool, True)
        self.hook(self.s('puts'), self.puts, True)
        self.hook(self.s('putc'), lambda ch,*_: self.text.append(chr(ch & 255)), True)
        m.hook_add(uc.UC_HOOK_INTR, lambda _, intno, __: need(False, 'Unexpected ARM interrupt %d' % intno))
        for i in range(7):
            self.hook(CODE+4*(i+1), lambda *args, i=i: self.method(i, *args), True)

    def put(self, addr, *v):
        self.m.mem_write(addr, struct.pack('<%dI' % len(v), *v))

    def get(self, addr):
        return struct.unpack('<I', self.m.mem_read(addr, 4))[0]

    def string(self, addr, limit=512):
        data = bytearray()
        while len(data) < limit:
            n = min(64, limit-len(data), 4096-(addr % 4096))
            chunk = bytes(self.m.mem_read(addr, n))
            if b'\0' in chunk:
                return (data + chunk[:chunk.index(0)]).decode('ascii')
            data.extend(chunk); addr += n
        raise ValueError('Unterminated guest string')

    def hook(self, addr, fn, replace=False):
        def handler(m, _, size, __):
            try:
                args = [self.r(reg) for reg in REG[:4]]
                val = fn(*args)
                if replace:
                    if val is not None:
                        m.reg_write(REG[0], val)
                    m.reg_write(PC, self.r(LR))
            except Exception as err:
                raise ValueError(f'{self.mode} at {addr:#x} from {self.r(LR):#x}: {err}') from err
        self.m.hook_add(uc.UC_HOOK_CODE, handler, begin=addr, end=addr)

    def after(self, callback):
        addr = self.r(LR)
        need(not addr % 4 and addr not in self.pending, 'Unexpected A32 return site')
        self.pending[addr] = callback
        if addr not in self.return_sites:
            self.return_sites.add(addr)
            def returned(*args):
                fn = self.pending.pop(addr, None)
                if fn:
                    fn(args[0])
            self.hook(addr, returned)

    def stop(self, *_):
        self.stopped = True
        self.m.emu_stop()

    def call(self, pc, *args):
        self.m.reg_write(SP, TOP-0x200)
        self.m.reg_write(LR, CODE)
        for reg, val in zip(REG, args):
            self.m.reg_write(reg, val)
        self.stopped = False
        try:
            self.m.emu_start(pc, 0, count=3_000_000)
        except uc.UcError as err:
            raise ValueError(f'{self.mode}: {err} at pc={self.r(PC):#x}, lr={self.r(LR):#x}') from err
        need(self.stopped and not self.pending, f'{self.mode}: instruction budget or missing service return')
        return self.r(REG[0])

    def alloc(self, n):
        ptr = self.heap
        need(0 < n <= 4096 and ptr+n < RAM+0xfe00, 'Unexpected allocation')
        self.heap = (ptr+n+15) & ~15
        self.allocations[ptr] = n
        return ptr

    def calloc(self, n, size, *_):
        return self.alloc(n*size)   # Private allocation arena starts zeroed; no address reused

    def malloc(self, n, *_):
        if self.inventory_active and self.mode == 'text_allocation_error' and not self.console_alloc_fail:
            self.console_alloc_fail = True
            return 0
        return self.alloc(n)

    def free(self, ptr, *_):
        need(ptr in self.allocations, 'Unexpected free')
        del self.allocations[ptr]

    def allocate_pool(self, typ, n, out, *_):
        need((typ, n) == (6, 320) and out == self.s('systab')+68, 'Unexpected configuration-table allocation')
        self.put(out, self.alloc(n))
        return 0

    def puts(self, addr, *_):
        self.text.append(self.string(addr))

    def method(self, i, this, b, c, _):
        need(self.inventory_active and this == VTABLE and self.r(SP)%8 == 0, 'Unexpected MP invocation context')
        need(i in (0, 1, 6), f'Forbidden MP vtable slot {i} invoked')
        def output(ptr, n=4, alignment=4):
            need(STACK <= ptr <= TOP-n and not ptr%alignment, 'Invalid query output pointer')
            return ptr
        if i == 0:
            self.methods.append('GetNumberOfProcessors')
            need(b != c, 'Aliased count outputs')
            self.put(output(b), 3); self.put(output(c), 2)
            return DEVICE if self.mode == 'mp_count_error' else 0
        if i == 6:
            self.methods.append('WhoAmI'); self.put(output(b), 1)
            return 0
        need(b < len(ROWS) and bytes(self.m.mem_read(output(c, 48, 8), 48)) == bytes(48),
             'Invalid/surplus/extended-topology GetProcessorInfo or stale output buffer')
        self.methods.append(f'GetProcessorInfo:{b}')
        self.m.mem_write(c, struct.pack('<Q4I', *ROWS[b]))
        return DEVICE if self.mode == 'mp_info_error' and b == 2 else 0

    def install(self):
        self.call(self.s('efi_save_gd'))
        self.put(self.s('app_gd'), GD)
        root = self.handle()
        self.put(self.s('efi_root'), root)
        st, bs, out = map(self.s, ('systab', 'efi_boot_services', 'efi_con_out'))
        need(self.get(st+60) == self.get(st+44) == 0, 'Expected uninitialized dynamic system-table fields')
        need(self.call(self.s('efi_initialize_system_table')) == 0, 'System table initialization failed')
        need(bytes(self.m.mem_read(st, 8)) == b'IBI SYST' and bytes(self.m.mem_read(bs, 8)) == b'BOOTSERV'
             and self.get(st+60) == bs and self.get(st+44) == out and self.get(bs+172) == self.s('efi_locate_protocol')
             and self.get(out+4) == self.s('efi_cout_output_string'), 'Unexpected linked EFI ABI or method slot')
        # Always retain an unrelated root handle. Register fixture protocols via real linked U-Boot code.
        has_gop = self.mode not in ('no_protocols', 'mp_without_gop')
        has_mp = self.mode not in ('gop_only', 'no_protocols', 'text_allocation_error')
        self.expected_ifaces = (GOP_OPAQUE if has_gop else None,
                                (0 if self.mode == 'mp_null' else VTABLE) if has_mp else None)
        for guid, iface in zip((self.s('efi_gop_guid'), MPID), self.expected_ifaces):
            if iface is not None:
                need(self.call(self.s('efi_add_protocol'), self.handle(), guid, iface) == 0, 'Protocol installation failed')
        need(bytes(self.m.mem_read(self.s('efi_gop_guid'), 16)) == GOP, 'Wrong packed GOP GUID')
        # Catch any other Boot Services or ConOut method if called during the query. GOP itself is unmapped.
        forbidden = {self.get(bs+i) for i in range(24, self.get(bs+12), 4)} | {self.get(out+i) for i in range(0, 36, 4)}
        forbidden -= {0, self.get(bs+172), self.get(out+4)}
        for addr in forbidden:
            self.hook(addr, lambda *_, addr=addr: need(not self.inventory_active, f'Unexpected EFI method at {addr:#x}'))

    def handle(self):
        self.put(SCRATCH, 0)
        need(self.call(self.s('efi_create_handle'), SCRATCH) == 0 and self.get(SCRATCH), 'Handle creation failed')
        return self.get(SCRATCH)

    def inventory(self, image, table, *_):
        need(image == 0 and table == self.s('systab') and not self.inventory_active and self.query_rc is None
             and self.get(self.s('entry_count')) == 0, 'Not called as EFI query with actual system table')
        self.inventory_active = True
        self.events.append('query')
        def done(rc):
            self.inventory_active = False
            self.query_rc = hx(rc)
            self.events.append('query_return')
        self.after(done)

    def locate(self, guid, registry, out, *_):
        need(self.inventory_active and registry == 0 and self.get(out) == 0, 'Bad LocateProtocol inputs')
        name = NAMES[bytes(self.m.mem_read(guid, 16))]
        def result(rc):
            self.lookups.append((name, hx(rc), hx(self.get(out))))
        self.after(result)

    def attach_loader(self, dispatch_site):
        for name in ('efi_init_obj_list', 'efi_install_fdt', 'winprobe_install_acpi'):
            self.hook(self.s(name), lambda *_, name=name: self.events.append(name) or 0, True)
        def ram(name, start, size, out):
            need(self.string(name) == 'sd-diagnostics' and (start, size) == (self.p.lo, self.p.hi-self.p.lo), 'Not embedded RAM disk')
            self.put(out, BLK); self.events.append('RAM blkmap'); return 0
        def path(iface, dev, target, dpp):
            need((self.string(iface), self.string(dev), self.string(target)) == ('blkmap','3:1','/EFI/BOOT/BOOTARM.EFI'),
                 'Not the fixed Windows RAM ESP boot path')
            self.put(dpp, DISK); self.put(self.get(self.r(SP)), FILE)
            self.events.append('RAM ESP /EFI/BOOT/BOOTARM.EFI'); return 0
        def load(policy, parent, file, source):
            sp = self.r(SP)
            need((policy, parent, file, source, self.get(sp)) == (0, self.get(self.s('efi_root')), FILE, 0, 0), 'Wrong LoadImage')
            self.put(self.get(sp+4), LOADED); self.events.append('LoadImage'); return 0
        def loaded(handle, guid, out, _):
            need(handle == LOADED and guid == self.s('efi_guid_loaded_image'), 'Wrong loaded image protocol')
            self.put(out, LOADED_INFO); return 0
        def disk(h, buf, size, _):
            need(h == DISK and size >= 11, 'Wrong disk identity query')
            self.m.mem_write(buf, b'blkmap 3:1\0'); return 0
        def sync(*_):
            self.syncs.append(''.join(self.text).splitlines()); self.events.append('video_sync_all')
        def delay(microseconds, *_):
            need(not self.inventory_active and self.query_rc is not None and len(self.syncs) == 2
                 and self.events[-1] == 'video_sync_all' and not self.delay_us and microseconds == 15_000_000
                 and self.syncs[-1] == ''.join(self.text).splitlines(), 'Wrong delay or final screen not synchronized')
            self.delay_us = microseconds; self.events.append('udelay(15000000)')
        def dispatch(handle, opts, *_):
            need((handle, opts) == (LOADED, 0) and self.query_rc is not None and not self.inventory_active
                 and self.get(self.s('entry_count')) == 1 and self.r(LR) == dispatch_site+4
                 and self.events[-1] == 'udelay(15000000)', 'Wrong Windows dispatch site, handle, options, or EFI world')
            self.events.append('do_bootefi_exec'); self.stop()
        for name, fn in [('blkmap_create_ramdisk',ram),('efi_dp_from_name',path),('efi_load_image',load),
                         ('efi_handle_protocol',loaded),('efi_disk_get_device_name',disk),('icache_status',lambda *_: 1),
                         ('video_sync_all',sync),('udelay',delay)]:
            self.hook(self.s(name), fn, True)
        self.hook(self.s('do_bootefi_exec'), dispatch)
        self.hook(self.s('mocha_mp_inventory'), self.inventory)
        self.hook(self.s('efi_locate_protocol'), self.locate)

    def measure(self, start):
        self.call(start)
        expect_events = ['efi_init_obj_list','efi_install_fdt','winprobe_install_acpi','RAM blkmap',
                         'RAM ESP /EFI/BOOT/BOOTARM.EFI','LoadImage','video_sync_all','query','query_return']
        need(self.events == expect_events + ['video_sync_all','udelay(15000000)','do_bootefi_exec']
             and self.delay_us == 15_000_000, f'Wrong flow or hold: {self.events}, {self.delay_us} us')
        lines = ''.join(self.text).splitlines()
        expect, rc, methods = expected(self.mode, self.expected_ifaces)
        startup = 'Starting signed Windows diagnostics from blkmap 3:1 (268435456 bytes RAM)'
        screen = [startup, '', 'Mocha R7 | CPU firmware inventory before Windows', *expect,
                  'Mocha R7 | query rc=%08x | Windows continues in 15 seconds' % rc]
        need(lines == screen and self.syncs == [[startup], screen], f'{self.mode}: unexpected screen or sync: {lines}')
        lookups = [(name, hx(NF if iface is None else 0), hx(iface or 0)) for name, iface in zip(('GOP','MP'), self.expected_ifaces)]
        if self.mode == 'text_allocation_error':
            lookups = []
        need((self.methods, self.lookups, self.query_rc) == (methods, lookups, hx(rc)),
             f'{self.mode}: unexpected calls or status: {self.methods}, {self.lookups}, {self.query_rc}')
        return dict(console=lines, query_return=self.query_rc, linked_locate_returns=[dict(protocol=n, status=s, interface=p)
                    for n,s,p in self.lookups], foreign_mp_calls=self.methods, forbidden_mp_calls=0,
                    hold_us=self.delay_us, dispatch_handle_is_loaded_ram_windows_image=True, flow=self.events)


def expected(mode, ifaces):
    if mode == 'text_allocation_error':
        return [], OOR, []
    g, m = ifaces
    rows = ['begin schema=mp-query/1 phase=pre-ebs r6_binding=none']
    for name, iface in zip(('GOP','MP'), ifaces):
        rows.append('locate name=%s status=%s interface=%s' % (name, hx(NF if iface is None else 0),
                    'unknown' if iface is None else 'present' if iface else 'null'))
    calls = []
    if m is None:
        result, rc = ('mp_not_found' if g else 'mp_not_found_no_control'), NF
    elif not m:
        result, rc = 'mp_null_interface', DEVICE
    else:
        calls.append('GetNumberOfProcessors')
        if mode == 'mp_count_error':
            rows.append('count status='+hx(DEVICE)); result, rc = 'count_failed', DEVICE
        else:
            rows.extend(['count status=0x00000000 total=0x00000003 enabled=0x00000002',
                         'who status=0x00000000 handle=0x00000001 range=valid'])
            calls.append('WhoAmI')
            for i, (ident, flags, package, core, thread) in enumerate(ROWS):
                calls.append('GetProcessorInfo:%d' % i)
                if mode == 'mp_info_error' and i == 2:
                    rows.append('info handle=%s status=%s' % (hx(i),hx(DEVICE)))
                    continue
                rows.append(('info handle=%s status=0x00000000 id=0x%016x flags=%s bsp=%d enabled=%d healthy=%d'
                             ' package=%s core=%s thread=%s') % (hx(i),ident,hx(flags),bool(flags&1),bool(flags&2),
                                                                 bool(flags&4),hx(package),hx(core),hx(thread)))
            partial = mode == 'mp_info_error'
            rows.append('summary queried=0x00000003 read=%s enabled_seen=%s bsp_seen=0x00000001 truncated=0 caller_bsp=yes'
                        % (hx(2 if partial else 3),hx(1 if partial else 2)))
            result, rc = ('partial', DEVICE) if partial or not g else ('complete', 0)
    rows.append('end result=%s rc=%s' % (result,hx(rc)))
    return rows, rc, calls


def run(image_path, nm_path=None):
    image = Path(image_path)
    p = Packed(image, nm_path or image.with_name('firmware.nm'))
    caller = 'start_ram_windows' if 'start_ram_windows' in p.symbols else '__wrap_main_loop'
    start = p.one_call(caller, 'efi_init_obj_list')
    dispatch = p.one_call(caller, 'do_bootefi_exec')
    cases = {}
    for case in CASES:
        machine = Machine(p, case)
        machine.install(); machine.attach_loader(dispatch)
        cases[case] = machine.measure(start)
    return dict(format='mocha-packed-pre-ebs-mp-replay-v1', image_sha256=p.digest, nm_sha256=p.map_hash,
                packed_gpt_sha256=p.gpt_hash, guest_embedded_gpt_bytes_mapped=0, packed_disk_offset=p.disk_offset,
                start_site=hx(start), windows_dispatch_call_site=hx(dispatch), cases=cases,
                linked=['board Windows loader from EFI init call site','efi_initialize_system_table','efi_create_handle',
                        'efi_add_protocol','efi_locate_protocol','EFI context switches','mocha_mp_inventory',
                        'efi_cout_output_string','UTF-16 conversion','printf formatting'],
                modeled=['successful prior board setup; firmware global data and allocation',
                         'synthetic protocol population; foreign MP method responses; GOP is an unreadable token',
                         'FDT, ACPI, RAM disk and verified loaded-image handle; no payload or GPT in guest',
                         'console sink at puts/putc, video sync and delay; stop upon entry to Windows dispatcher'],
                limits='Host instruction replay only: not boot, platform protocol discovery, hardware screen, elapsed time, OS entry, AP execution or a tablet transcript.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', nargs='?', type=Path, default=OUT/IMAGE)
    parser.add_argument('--nm', type=Path)
    parser.add_argument('--verify', nargs='?', const=OUT/'replay.json', type=Path, metavar='RECEIPT')
    args = parser.parse_args()
    result = run(args.image, args.nm)
    if args.verify:
        need(result == json.loads(regular(args.verify).read_bytes()), 'Stored packed replay does not match')
        print('Verified', len(result['cases']), 'packed ARM cases:', result['image_sha256'])
    else:
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
