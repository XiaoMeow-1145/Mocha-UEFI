"""Run the linked ACPI installer (winprobe_install_acpi) in Unicorn and return every table it publishes.

Same model as ../cpu-handoff/board_replay.py's good-board case without any offered AP page: the sealed
board inputs, one table page and one parking page allocated, one configuration table installed. Unlike
that file, the root entries are returned, not assumed.
"""
import hashlib
import struct

import unicorn as uc
from handoff_check import ACPI_GUID, R, board
from build_sd_diagnostic import PAGE
from resident_tests import HID


def need(ok, message):
    if not ok:
        raise SystemExit('FAIL: ' + message)


def tables(out, base):
    prefix = (out / 'firmware-prefix.bin').read_bytes()
    suffix = (out / 'firmware-suffix.bin').read_bytes()
    syms = {n: (int(a, 16), t, 0) for a, t, n in
            (line.split() for line in (out / 'firmware.nm').read_text().splitlines() if len(line.split()) == 3)}
    dt = (base / 'board-touch.dtb').read_bytes()
    start, low, hi, end = [syms[k][0] for k in ('_start', 'diagnostic_media', 'diagnostic_media_end', '_end')]
    need(len(prefix) == PAGE + low - start and suffix[end - hi:end - hi + len(dt)] == dt, 'linked extents')
    vm = board.Replay(prefix[PAGE:], syms)
    m, s = vm.uc, vm.s
    size = (end - start + 4095) & ~4095
    if size > vm.image_size:
        m.mem_map(start + vm.image_size, size - vm.image_size)
    m.mem_write(hi, suffix[:end - hi])
    m.mem_write(s['__bss_start'], bytes(s['__bss_end'] - s['__bss_start']))
    m.mem_map(HID & ~4095, 4096)
    vm.put(HID, 0x4011)
    vm.put(s['boot'], 17)
    m.mem_write(s['mocha_touch_hw'] + 20, bytes((0x4a, 0)))
    fdt = 0x21000000
    m.mem_map(fdt, (len(dt) + 4095) & ~4095)
    m.mem_write(fdt, dt)
    vm.put(board.GD + 8, fdt)
    reads, writes = [], []

    def watch(machine, access, addr, size, value, _):
        (reads if access == uc.UC_MEM_READ else writes).append(addr)
    m.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, watch, begin=HID & ~4095, end=HID | 4095)
    table, box, timer = [R + x for x in (0x6000, 0x7000, 0x4700)]
    allocations, installed, flushes, events = [], [], [], []

    def pages(kind, mt, n, outptr):
        plan = [(9, table), (0, box)]
        need(len(allocations) < len(plan), 'unexpected allocation')
        typ, addr = plan[len(allocations)]
        need((kind, mt, n) == (0, typ, 1), 'wrong table/parking allocation')
        m.mem_write(addr, bytes([0xa5]) * 4096)
        m.mem_write(outptr, struct.pack('<Q', addr))
        allocations.append(mt)
        return 0

    def guid(ptr):
        need(bytes(m.mem_read(ptr, 16)) == ACPI_GUID, 'unexpected configuration GUID')

    def get(ptr, *_):
        guid(ptr)
        return installed[-1] if installed else 0

    def put(ptr, pa, *_):
        guid(ptr)
        installed.append(pa)
        return 0

    def event(kind, priority, cb, ctx):
        need(cb == s['winprobe_timer_before_ebs'] and ctx == s['timer_probe_resources'], 'wrong timer event')
        vm.put(timer, R + 0x4800)
        events.append((kind, priority))
        return 0

    def flush(lo, hi_, *_):
        flushes.append((lo, hi_))
        return 0
    for f in ('__efi_entry_check', '__efi_exit_check', 'printf', 'puts'):
        vm.intercept(f, lambda *_: 0)
    for f, fn in (('efi_allocate_pages', pages), ('efi_get_configuration_table', get),
                  ('efi_install_configuration_table', put), ('efi_create_event', event),
                  ('flush_dcache_range', flush)):
        vm.intercept(f, fn)
    vm.put(s['systab'] + 60, s['efi_boot_services'])
    rc = vm.run(s['winprobe_install_acpi'], (R + 0x4400, timer, 0), count=15_000_000)
    need(reads == [HID] and not writes, 'unexpected chip-ID access')
    need(rc == 0 and installed == [table] and allocations == [9, 0] and flushes == [(box, box + 4096)] and
         len(events) == 1, f'installer resources: {rc:#x} {allocations} {installed} {flushes} {events}')
    page = bytes(m.mem_read(table, 4096))

    def sdt(addr):
        need(table <= addr <= table + 4096 - 36, 'table outside the allocated page')
        n = struct.unpack_from('<I', page, addr - table + 4)[0]
        need(36 <= n <= table + 4096 - addr, 'table length outside the allocated page')
        blob = page[addr - table:addr - table + n]
        need(sum(blob) % 256 == 0, 'table checksum')
        return blob
    rsdp = page[:36]
    need(rsdp[:8] == b'RSD PTR ' and rsdp[15] == 2 and sum(rsdp[:20]) % 256 == sum(rsdp) % 256 == 0, 'RSDP')
    rsdt = sdt(struct.unpack_from('<I', rsdp, 16)[0])
    xsdt = sdt(struct.unpack_from('<Q', rsdp, 24)[0])
    need(rsdt[:4] == b'RSDT' and xsdt[:4] == b'XSDT', 'ACPI roots')
    root = [x for x, in struct.iter_unpack('<I', rsdt[36:])]
    need(root == [x for x, in struct.iter_unpack('<Q', xsdt[36:])], 'RSDT and XSDT entries differ')
    entries = [sdt(pa) for pa in root]
    fadt = entries[0]
    need(fadt[:4] == b'FACP', 'first root entry is not the FADT')
    dsdt = sdt(struct.unpack_from('<I', fadt, 40)[0])
    return dict(table_page=table, parking_page=box, page=page, rsdp=rsdp, rsdt=rsdt, xsdt=xsdt,
                root=root, entries=entries, dsdt=dsdt, parking=bytes(m.mem_read(box, 4096)))


def compare(base, new, csrt_body):
    """The candidate equals the board-run baseline except for root entry 2."""
    sig = lambda t: [e[:4].decode() for e in t['entries']]
    need(sig(base) == ['FACP', 'APIC', 'GTDT', 'SSDT'], 'baseline root is not FACP, APIC, GTDT, SSDT')
    need(sig(new) == ['FACP', 'APIC', 'CSRT', 'SSDT'], 'candidate root is not FACP, APIC, CSRT, SSDT')
    need(b'GTDT' not in new['rsdt'] + new['xsdt'] and
         not any(e[:4] == b'GTDT' for e in new['entries']), 'a GTDT is still published')
    for i in (0, 1, 3):
        need(base['entries'][i] == new['entries'][i] and base['root'][i] == new['root'][i],
             f'root entry {i} changed')
    need(base['dsdt'] == new['dsdt'] and base['rsdp'] == new['rsdp'] and base['parking'] == new['parking'],
         'DSDT, RSDP or parking page changed')
    csrt = new['entries'][2]
    need(len(csrt) == 36 + len(csrt_body) and csrt[36:] == csrt_body and csrt[8] == 0 and
         struct.unpack_from('<I', csrt, 4)[0] == len(csrt), 'CSRT is not header + the fixed body')
    need(csrt[10:16] == base['entries'][2][10:16] and csrt[16:24] == base['entries'][2][16:24],
         'CSRT OEM fields differ from the other tables')
    group = struct.unpack_from('<I4sIHHHHI', csrt, 36)
    need(group == (24 + 5 * 12, b'NVDA', 0, 0x000a, 0, 0, 0, 0), 'CSRT group header')
    desc = [struct.unpack_from('<IHHI', csrt, 60 + 12 * i) for i in range(5)]
    need(desc == [(12, 2, 0, i) for i in range(5)], 'CSRT descriptors')
    # Outside root entry 2 and the two root checksums, the root tables are identical.
    for name in ('rsdt', 'xsdt'):
        a, b = bytearray(base[name]), bytearray(new[name])
        width = 4 if name == 'rsdt' else 8
        for t in (a, b):
            t[9] = 0
            t[36 + 2 * width:36 + 3 * width] = bytes(width)
        need(a == b, name + ' differs outside entry 2')
    off = new['root'][2] - new['table_page']
    need(base['page'][off:off + len(csrt)] == bytes([0xa5]) * len(csrt) or
         base['page'][off:off + len(csrt)] == bytes(len(csrt)),
         'the CSRT lies over bytes the baseline used')
    gt = base['root'][2] - base['table_page']
    h = lambda b: hashlib.sha256(b).hexdigest()
    return dict(model='Unicorn replay of the linked winprobe_install_acpi; inputs as in ../cpu-handoff/board_replay.py',
                baseline_root=sig(base), root=sig(new), gtdt_published=False,
                unreferenced_gtdt_bytes_still_in_page=new['page'][gt:gt + 4] == b'GTDT',
                identical_to_baseline=['RSDP', 'FACP', 'APIC', 'SSDT', 'DSDT', 'parking page',
                                       'RSDT and XSDT except entry 2 and checksum'],
                csrt=dict(bytes=len(csrt), sha256=h(csrt), offset_in_table_page=off, revision=csrt[8],
                          group=dict(vendor='NVDA', subvendor=0, device=0x000a, subdevice=0, revision=0,
                                     shared_info_bytes=0),
                          descriptors=[dict(length=12, type=2, subtype=0, uid=i) for i in range(5)]),
                tables={e[:4].decode(): dict(bytes=len(e), sha256=h(e)) for e in new['entries']},
                dsdt_sha256=h(new['dsdt']), madt_gicc_count=new['entries'][1].count(bytes([11, 76])))
