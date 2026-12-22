"""Replay the real board ACPI publishers, power providers and EFI virtual transition."""
import hashlib
import importlib.util
import struct
import uuid

from build_sd_diagnostic import BASE, require
from release_inputs import MTIB, MTIB_HEADER

REPLAY_PATH = BASE / 'pio-1m/boot-logo/reset-check/check.py'
SPEC = importlib.util.spec_from_file_location('portrait_reset_replay', REPLAY_PATH)
board = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(board)
R = board.SCRATCH
ACPI_GUID = uuid.UUID('8868e871-e4f1-11d3-bc22-0080c73c8881').bytes_le
GOP_GUID = uuid.UUID('9042a9de-23dc-4a38-96fb-7aded080516a').bytes_le
BITMAP_HASH = '41235c722781fca496316feabcd71e315ff77f1fe9e81de490593ca649276eca'


def machine(binary, symbols):
    start = symbols['_start'][0]
    with binary.open('rb') as f:
        if 'diagnostic_media' not in symbols:
            return board.Replay(f.read(), symbols)
        head = f.read(symbols['diagnostic_media'][0] - start)
        vm = board.Replay(head, symbols)
        # The RAM GPT itself is irrelevant to these calls. Relocation and .data
        # following that GPT must be present for the real EBS/SVAM code.
        high = symbols['diagnostic_media_end'][0]
        f.seek(high - start)
        tail = f.read()
        need = (high - start + len(tail) + 4095) & ~4095
        if need > vm.image_size:
            vm.uc.mem_map(start + vm.image_size, need - vm.image_size)
            vm.image_size = need
        vm.uc.mem_write(high, tail)
        return vm


def published(vm, dtb, aml, mode):
    base, parking, logo = (R + n for n in (0x6000, 0x7000, 0x8000))
    dt, bmp, blt = 0x21000000, 0x21010000, 0x21050000
    vm.uc.mem_map(dt, 0x100000)
    vm.uc.mem_write(dt, dtb.read_bytes())
    vm.put(board.GD + 8, dt)
    requested = [(9, base), (0, parking)] + ([(9, logo)] if mode == 'desktop' else [])
    installed = []
    timer = R + 0x4700
    events = []
    def create_event(kind, priority, callback, ctx):
        require(callback == vm.s['winprobe_timer_before_ebs'] and ctx == vm.s['timer_probe_resources'], 'Timer event binding')
        out = vm.get(vm.uc.reg_read(board.UC_ARM_REG_SP) + 4)
        require(out == timer, 'Timer event output')
        vm.put(out, R + 0x4800)
        events.append((kind, priority))
        return 0
    def pages(kind, memtype, count, out):
        expected, address = requested.pop(0)
        require((kind, memtype, count) == (0, expected, 1), 'ACPI page allocation')
        vm.uc.mem_write(address, bytes([0xa5]) * 4096)
        vm.uc.mem_write(out, struct.pack('<Q', address))
        return 0
    def get(ptr, *_):
        require(bytes(vm.uc.mem_read(ptr, 16)) == ACPI_GUID, 'ACPI GUID lookup')
        return installed[-1] if installed else 0
    def put(ptr, addr, *_):
        require(bytes(vm.uc.mem_read(ptr, 16)) == ACPI_GUID, 'ACPI GUID publish')
        installed.append(addr)
        return 0
    for name in ('__efi_entry_check','__efi_exit_check','flush_dcache_range','printf','video_sync_all'):
        vm.intercept(name, lambda *_: 0)
    for name, fn in [('efi_allocate_pages', pages), ('efi_get_configuration_table', get),
                     ('efi_install_configuration_table', put), ('efi_create_event', create_event)]:
        vm.intercept(name, fn)
    vm.put(vm.s['systab'] + 60, vm.s['efi_boot_services'])
    require(vm.run(vm.s['winprobe_install_acpi'], (R+0x4400,timer,0), count=15_000_000) == 0 and len(events) == 1,
            'Board installer or before-EBS timer hook failed')
    if mode == 'desktop':
        gop, gmode, info = (R+n for n in (0x4000,0x4100,0x4200))
        def locate(p, handle, out, _):
            require(bytes(vm.uc.mem_read(p,16)) == GOP_GUID and handle == 0, 'GOP lookup')
            vm.put(out, gop)
            return 0
        def pool(kind, size, out, _):
            require((kind, size) == (4, 240886), 'Portrait bitmap allocation')
            vm.put(out, bmp)
            return 0
        vm.put(gop+12, gmode)
        vm.put(gmode+8, info)
        vm.put(info+4, 1536)
        vm.put(info+8, 2048)
        vm.put(gop+8, R+0x200)
        vm.uc.mem_write(R+0x200, struct.pack('<II', 0xe3a00000, 0xe12fff1e))
        for name, fn in [('efi_locate_protocol', locate), ('efi_allocate_pool', pool), ('free', lambda *_: 0),
                         ('malloc',lambda *_: blt), ('console_route',lambda *_: R+0x4300), ('iomux_doenv',lambda *_: 0)]:
            vm.intercept(name, fn)
        vm.run(vm.s['mocha_boot_logo_begin'], (R+0x4500,), count=15_000_000)
    require(not requested and installed == ([base,logo] if mode == 'desktop' else [base]), 'ACPI publication count')
    def sdt(addr):
        count = vm.get(addr+4)
        require(36 <= count <= 4096, 'Invalid ACPI length')
        b = bytes(vm.uc.mem_read(addr,count))
        require(sum(b) % 256 == 0, 'Invalid ACPI checksum')
        return b
    def roots(addr):
        b = bytes(vm.uc.mem_read(addr,36))
        require(b[:8] == b'RSD PTR ' and b[15] == 2 and sum(b[:20]) % 256 == sum(b) % 256 == 0, 'RSDP checksums')
        lists = []
        for name, offset, fmt in [(b'RSDT',16,'<I'),(b'XSDT',24,'<Q')]:
            table = sdt(struct.unpack_from(fmt, b, offset)[0])
            require(table[:4] == name, 'ACPI root signature')
            lists.append([item for item, in struct.iter_unpack(fmt,table[36:])])
        require(lists[0] == lists[1], 'RSDT and XSDT differ')
        return lists[0]
    old, latest = roots(installed[0]), roots(installed[-1])
    tables = [sdt(addr) for addr in latest]
    names = [t[:4].decode() for t in tables]
    require(old == latest[:3] and names == ['FACP','APIC','GTDT'] + (['BGRT'] if mode == 'desktop' else []), 'Lost a root entry')
    fadt, madt, gtdt = tables[:3]
    dsdt = struct.unpack_from('<I', fadt, 40)[0]
    expected = bytearray(268)
    struct.pack_into('<I', expected, 40, dsdt)
    expected[45], expected[131] = 8, 1
    struct.pack_into('<I', expected, 112, 1 << 20)
    struct.pack_into('<Q', expected, 140, dsdt)
    require(fadt[8] == 5 and fadt[36:] == expected[36:], 'Changed FADT 5.1 tablet power contract')
    require(madt[44] == 11 and madt[44 + madt[45]] == 12 and 44+madt[45]+madt[45+madt[45]] == len(madt), 'MADT GICC/GICD count')
    require(len(gtdt) == 96 and not any(gtdt[88:96]), 'Unexpected GTDT platform timers')
    installed_dsdt = sdt(dsdt)
    require(installed_dsdt[:4] == b'DSDT' and installed_dsdt[36:] == aml[36:], 'Installed primary DSDT body')
    if mode == 'desktop':
        bgrt = tables[3]
        require(len(bgrt) == 56 and bgrt[36:40] == bytes([1,0,1,0]) and struct.unpack_from('<Q', bgrt,40)[0] == bmp and
                hashlib.sha256(vm.uc.mem_read(bmp,240886)).hexdigest() == BITMAP_HASH, 'Published portrait bitmap')
    return installed_dsdt, dict(rsdp_rsdt_xsdt_checksums=True, root_entries=names, madt=['GICC','GICD'],
                                gtdt_platform_timers=0, fadt='5.1 tablet HW_REDUCED_ACPI; PSCI, reset GAS and sleep GAS zero',
                                installed_dsdt_sha256=hashlib.sha256(installed_dsdt).hexdigest(), before_ebs_timer_registered=True)


def virtual(vm, complete, zero_i2c_va=False, revision=None):
    s = vm.s
    prop = board.properties(vm)
    controls = board.boot_controls(vm)
    for name in ('__efi_entry_check','__efi_exit_check','puts','printf','mocha_touch_platform_init','mocha_touch_decoder_init',
                 'mocha_touch_decoder_evidence'):
        vm.intercept(name, lambda *_: 0)
    vm.intercept('mocha_touch_platform_stage', lambda *_: 17)
    vm.run(s['mocha_touch_init'])
    hw = s['mocha_touch_hw']
    pages = [(hw+4,0x60006358,0x70,0x41000000), (hw+8,0x6000d434,4,0x42000000), (hw,0x7000c700,0x70,0x43000000)]
    vm.intercept('efi_add_memory_map', lambda *_: 0)
    for slot, pa, length, _ in pages:
        vm.put(slot, pa)
        require(vm.run(s['mocha_touch_add_mmio'], (slot,length)) == 0, 'Failed to register board MMIO')
    rt, systab = s['efi_runtime_services'], s['systab']
    vm.run(s['efi_variables_boot_exit_notify'])
    vm.run(s['efi_runtime_detach'])
    require(vm.get(rt+64) == s['efi_reset_system'] and vm.get(rt+40) == s['winprobe_set_virtual_address_map'], 'Detached runtime slots')
    old = vm.base
    alias = 0xa1000000
    n = (s['__efi_runtime_stop']-old + 4095)//4096
    desc = struct.Struct('<IIQQQQ')
    maps = [desc.pack(5,0,old,alias,n,1<<63 | 8), desc.pack(6,0,board.POOL,0x30000000,1,1<<63 | 8)]
    for _, pa, _, va in pages if complete else pages[:-1]:
        virtual_base = 0 if zero_i2c_va and pa == 0x7000c700 else va
        maps.append(desc.pack(11,0,pa & ~4095,virtual_base,1,1<<63 | 1))
    valid = complete and not zero_i2c_va
    vm.uc.mem_write(board.DESC, b''.join(maps))
    require(vm.run(vm.get(rt+40), (len(maps)*desc.size,desc.size,1,board.DESC)) == 0, 'Actual SetVirtualAddressMap failed')
    vm.uc.mem_map(alias, 4096*n)
    vm.uc.mem_write(alias, bytes(vm.uc.mem_read(old,4096*n)))
    vm.uc.mem_unmap(old,vm.image_size)
    delta = alias-old
    rt = vm.get(systab+delta+56)
    require(rt == s['efi_runtime_services']+delta and vm.get(rt+48) == s['efi_get_variable_runtime']+delta, 'Aliased runtime table')
    for slot, pa, _, va in pages:
        require(vm.get(slot+delta) == (va+(pa & 4095) if valid else 0), 'MMIO rebase/invalidation mismatch')
    board.reset_calls(vm,vm.get(rt+64))
    vm.crc(rt)
    vm.crc(systab+delta)
    name,guid,attrs,size,data = (R+i for i in (0x5000,0x5100,0x5200,0x5300,0x5400))
    vm.uc.mem_write(guid,uuid.UUID('885735a1-b302-48d0-8920-4d4f43485450').bytes_le)
    vm.put(R+0xf000,data)  # fifth ARM ABI argument for GetVariable
    vm.put(size,32)
    vm.uc.mem_write(name,'MochaTouchDiag\0'.encode('utf-16le'))
    require(vm.run(vm.get(rt+48),(name,guid,attrs,size)) == 0 and vm.get(attrs) == 6 and vm.get(size) == 16 and
            bytes(vm.uc.mem_read(data,8)) == b'MTDG' + bytes((1,16,3 if valid else 4,17)), 'MTDG after physical unmap')
    vm.put(size,64)
    vm.uc.mem_write(name,'MochaTouchSnapshot\0'.encode('utf-16le'))
    require(vm.run(vm.get(rt+48),(name,guid,attrs,size)) == 0 and vm.get(attrs) == 6 and vm.get(size) == 64,
            'MTSN runtime read after physical unmap')
    snap = bytes(vm.uc.mem_read(data,64))
    require(snap[:8] == b'MTSN' + bytes((1,64,3 if valid else 4,17)) and
            snap[12:15] == bytes((3,7,7 if valid else 3)) and snap[20:40] == bytes(20),
            'MTSN EBS, SVAM, MMIO masks or no-poll snapshot after physical unmap')
    vm.put(size,0)
    vm.uc.mem_write(name,'MochaTouchState\0'.encode('utf-16le'))
    result = vm.run(vm.get(rt+48),(name,guid,attrs,size))
    require((result, vm.get(size)) == ((0x80000005,24) if valid else (0x8000000e,0)), 'MTCH after physical unmap')
    i2c_evidence = {}
    if revision == 6:
        length = MTIB['bytes']
        vm.uc.mem_write(name, (MTIB['name'] + chr(0)).encode('utf-16le'))
        vm.uc.mem_write(data, bytes([0xcc]) * (length + 8))
        vm.put(attrs, 0)
        vm.put(size, length)
        require(vm.run(vm.get(rt+48), (name, guid, attrs, size)) == 0 and vm.get(size) == length and
                vm.get(attrs) == 6 and bytes(vm.uc.mem_read(data, len(MTIB_HEADER))) == MTIB_HEADER and
                bytes(vm.uc.mem_read(data+length, 8)) == bytes([0xcc]) * 8, 'MTIB after physical unmap')
        i2c_evidence['i2c_boot'] = dict(MTIB, attributes=vm.get(attrs))
    return dict(**i2c_evidence, three_mmio_pages_present=complete, zero_i2c_virtual_start=zero_i2c_va, physical_firmware_unmapped=True,
                diag_status=3 if valid else 4, snapshot_flags=snap[12], registered_mask=snap[13], verified_mask=snap[14],
                actual_svam_success=True, runtime_reset_types_returned=[0,1,2,3], runtime_properties=prop['mask'],
                boot_time_power_providers_exercised=list(controls))


def check(work, mode, dtb, aml, revision=None):
    symbols = board.syms(work/'firmware.elf')
    def fresh():
        return machine(work/'firmware.bin',symbols)
    installed, acpi = published(fresh(),dtb,aml,mode)
    record = dict(acpi=acpi, mapped=virtual(fresh(), True, revision=revision),
                  missing_i2c_page=virtual(fresh(), False, revision=revision),
                  zero_i2c_va=virtual(fresh(), True, zero_i2c_va=True, revision=revision),
                  scope='Final linked ARM code and released DT, real libfdt, ACPI publishers, EBS detach and SVAM. EFI allocators, GOP, probe results and I/O are modeled.')
    return installed, record
