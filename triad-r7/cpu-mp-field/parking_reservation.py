#!/usr/bin/python3 -B
"""Read the published CPU0 parking address against the packed firmware's actual EFI map."""
import argparse
import json
import struct

import publish_query as q
from replay import CODE, GD, IMAGE, OOR, OUT, PC, RAM, REG, SP, TOP, Machine, Packed, hx, need, regular, uc

PAGE = 4096
CONTROL, BUF, CTX = RAM + 0x1100, RAM + 0x1200, RAM + 0x1500
RESULT = q.HERE / 'parking-reservation.json'


def role(snapshot, addr):
    need(addr % PAGE == 0, 'Unaligned page')
    hits = [r['type'] for r in snapshot['descriptors'] if int(r['start'], 16) <= addr and
            addr + PAGE <= int(r['start'], 16) + PAGE*r['pages']]
    need(len(hits) == 1, 'No unique full-page descriptor for ' + hx(addr))
    return hits[0]


class Reservation(Machine):
    def __init__(self, packed, tree, base, pages):
        self.attaching = False
        super().__init__(packed, 'gop_only')
        self.base, self.n = base, pages
        self.requests, self.frees, self.timer_events, self.flushes = [], [], [], []
        self.hid_reads, self.publish_rc, self.failure = 0, None, None
        self.acpi = None
        self.probing = False
        self.m.mem_map(base, pages*PAGE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        self.m.mem_write(base, bytes([0xa5])*(pages*PAGE))
        self.m.mem_map(q.FDT, (len(tree)+PAGE-1)&-PAGE, uc.UC_PROT_READ)
        self.m.mem_write(q.FDT, tree)
        self.put(GD+8, q.FDT)
        self.put(self.s('boot'), 17)
        self.m.mem_write(self.s('mocha_touch_hw')+20, bytes((0x4a, 0)))
        self.m.mem_map(q.HID & -PAGE, PAGE, uc.UC_PROT_READ)
        self.put(q.HID, 0x4011)
        self.m.hook_add(uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, self.peripheral,
                        begin=0x40000000, end=0x7fffffff)
        self.hook(self.s('efi_create_event'), self.event, True)
        self.hook(self.s('flush_dcache_range'), self.flush, True)
        self.hook(self.s('efi_allocate_pages'), self.alloc_seen)
        self.hook(self.s('efi_free_pages'), self.free_seen)
        self.hook(self.s('printf'), self.failure_seen)

    # Same chip and timer boundaries as the independent publication replay. Allocation is not stubbed.
    peripheral, event, flush = q.Joined.peripheral, q.Joined.event, q.Joined.flush

    def hook(self, addr, fn, replace=False):
        if self.attaching and addr == self.s('winprobe_install_acpi'):
            need(replace, 'Loader fixture no longer replaces publisher')
            super().hook(addr, self.publish_seen)
        else:
            super().hook(addr, fn, replace)

    def publish_seen(self, out, timer, usb, _):
        need(self.publish_rc is None and TOP-0x20000 <= out < TOP-16 and timer and not usb,
             'Unexpected ACPI installer arguments')
        self.events.append('winprobe_install_acpi')
        def done(rc):
            self.publish_rc = rc
            if rc == 0:
                self.acpi = struct.unpack('<QQ', self.m.mem_read(out, 16))
        self.after(done)

    def alloc_seen(self, kind, typ, count, ptr):
        if self.probing:
            return
        need((kind, count) == (0, 1) and typ in (0, 9), 'Unexpected page request')
        def done(rc):
            addr, = struct.unpack('<Q', self.m.mem_read(ptr, 8))
            self.requests.append(dict(type=typ, status=hx(rc), address=hx(addr) if rc == 0 else None))
        self.after(done)

    def free_seen(self, addr, high, count, _):
        if self.probing:
            return
        need(high == 0 and count == 1, 'Unexpected page release')
        self.after(lambda rc: self.frees.append(dict(address=hx(addr), status=hx(rc))))

    def failure_seen(self, fmt, stage, rc, _):
        if self.string(fmt).startswith('Diagnostic stopped at '):
            self.failure = (self.string(stage), rc)
            self.stop()

    def seed_pool(self):
        lmb = self.s('lmb')
        calls = []
        def observe(dst, width, count, _):
            calls.append((dst, width, count))
            def returned(ok):
                need(ok == 1, 'LMB array init failed')
                if len(calls) == 2:
                    self.stop()  # Do not invent a physical DRAM bank or run board memory discovery.
            self.after(returned)
        self.hook(self.s('alist_init'), observe)
        self.call(self.s('lmb_init'))
        need(calls == [(lmb, 12, 4), (lmb+12, 12, 4)] and self.m.mem_read(lmb+24, 1) == bytes(1),
             'Unexpected linked LMB list ABI or notification suppression')
        need(self.call(self.s('lmb_add'), self.base, self.n*PAGE) == 0, 'LMB arena registration failed')

    def memory_map(self):
        st = self.s('systab')
        need(self.get(self.get(st+60)+40) == self.s('efi_get_memory_map_ext'), 'Wrong GetMemoryMap slot')
        def query(size, dest):
            self.put(CONTROL, size, 0xabababab, 0, 0)
            self.put(TOP-0x200, CONTROL+12)  # Fifth AAPCS argument, descriptor version output.
            return self.call(self.s('efi_get_memory_map'), CONTROL, dest, CONTROL+4, CONTROL+8)
        need(query(0, 0) == 0x80000005 and self.get(CONTROL+4) == 0xabababab, 'Map sizing did not fail closed')
        size = self.get(CONTROL)
        need(0 < size <= 512 and size % 40 == 0 and (self.get(CONTROL+8), self.get(CONTROL+12)) == (40, 1),
             'Unexpected EFI descriptor ABI')
        self.m.mem_write(BUF-8, bytes([0xa5])*(size+16))
        need(query(size, BUF) == 0 and (self.get(CONTROL), self.get(CONTROL+8), self.get(CONTROL+12)) == (size, 40, 1)
             and self.m.mem_read(BUF-8, 8) == self.m.mem_read(BUF+size, 8) == bytes([0xa5])*8, 'Map readback failed')
        raw = bytes(self.m.mem_read(BUF, size))
        cursor, rows = self.base, []
        for typ, pad, phys, virt, pages, attr in struct.iter_unpack('<IIQQQQ', raw):
            need(pad == 0 and phys == virt == cursor and attr == 8 and pages > 0, 'Gap, overlap, or unexpected attributes')
            rows.append(dict(type=typ, start=hx(phys), pages=pages, attributes=hx(attr)))
            cursor += pages*PAGE
        need(cursor == self.base+self.n*PAGE, 'Map does not cover exactly the fixture pool')
        return dict(key=self.get(CONTROL+4), descriptor_size=40, version=1, sha256=q.sha(raw), descriptors=rows)

    def inspect_published(self, mmap, reference):
        table, box = self.acpi
        need((role(mmap, table), role(mmap, box)) == (9, 0) and table != box, 'ACPI/parking allocation type mismatch')
        st = self.s('systab')
        entry = self.get(st+68)
        need(self.get(st+64) == 1 and bytes(self.m.mem_read(entry, 16)) == q.ACPI and self.get(entry+16) == table,
             'No matching registered ACPI table')
        page = bytes(self.m.mem_read(table, PAGE))
        rsdp = page[:36]
        need(rsdp[:8] == b'RSD PTR ' and rsdp[15] == 2 and q.u32(rsdp, 20) == 36 and
             sum(rsdp[:20]) % 256 == sum(rsdp) % 256 == 0, 'Invalid RSDP')
        def sdt(addr):
            i = addr - table
            need(0 <= i <= PAGE-36, 'Table header out of bounds')
            n = q.u32(page, i+4)
            need(36 <= n <= PAGE-i and sum(page[i:i+n]) % 256 == 0, 'Invalid table length or checksum')
            return page[i:i+n]
        r, x = sdt(q.u32(rsdp, 16)), sdt(q.u64(rsdp, 24))
        refs = [a for a, in struct.iter_unpack('<I', r[36:])]
        need(r[:4] == b'RSDT' and x[:4] == b'XSDT' and refs == [a for a, in struct.iter_unpack('<Q', x[36:])],
             'RSDT/XSDT disagree')
        madts = [t for t in map(sdt, refs) if t[:4] == b'APIC']
        need(len(madts) == 1, 'No unique MADT')
        madt = madts[0]
        need(len(madt) == 144 and madt[44:46] == bytes((11, 76)) and q.u64(madt, 68) == box and
             self.m.mem_read(box, PAGE) == bytes([255])*4 + bytes(PAGE-4), 'GICC does not point to its cold page')
        # Compare all non-address bytes to the pinned earlier publisher, including CPU identity and flags.
        normalized = bytearray(madt)
        struct.pack_into('<Q', normalized, 68, q.BOX)
        normalized[9] = 0
        normalized[9] = -sum(normalized) & 255
        need(q.sha(normalized) == reference, 'MADT changed beyond the allocated address and checksum')
        return dict(rsdp=hx(table), uid=q.u32(madt, 52), parking=hx(box), madt_sha256=q.sha(madt),
                    normalized_madt_sha256=q.sha(normalized), cold_page_sha256=q.sha(self.m.mem_read(box, PAGE)))

    def exact_page_probe(self, addr, original, reusable):
        # Separate test calls in the stopped guest, never attributed to the board loader.
        def claim():
            self.m.mem_write(CTX, struct.pack('<Q', addr))
            rc = self.call(self.s('efi_allocate_pages'), 2, 2, 1, CTX)  # AllocateAddress, LoaderData
            need(self.m.mem_read(CTX, 8) == struct.pack('<Q', addr), 'Exact-address request moved')
            return rc

        self.probing = True
        try:
            initial_type = role(original, addr)
            rc = claim()
            new = self.memory_map()
            report = dict(address=hx(addr), before_type=initial_type, allocate_status=hx(rc))
            if not reusable:
                need(initial_type in (0, 9) and rc == q.fw.NF and new == original,
                     'An active parking or ACPI page could be claimed, or the map changed')
                return dict(**report, map_unchanged=True)
            need(initial_type == 7 and rc == 0 and role(new, addr) == 2 and new['key'] > original['key'],
                 'Rolled-back page not reusable at its exact address')
            second = claim()
            need(second == q.fw.NF and self.memory_map() == new, 'Duplicate claim not refused cleanly')
            freed = self.call(self.s('efi_free_pages'), addr, 0, 1)
            final = self.memory_map()
            need(freed == 0 and final['descriptors'] == original['descriptors'] and final['key'] > new['key'],
                 'Reused page did not return to conventional RAM')
            return dict(**report, while_held_type=role(new, addr), duplicate_status=hx(second),
                        free_status=hx(freed), after_free_type=role(final, addr),
                        map_keys=[original['key'], new['key'], final['key']])
        finally:
            self.probing = False

    def run(self, reference):
        self.install()
        self.seed_pool()
        initial = self.memory_map()
        need(all(r['type'] == 7 for r in initial['descriptors']), 'New arena not conventional RAM')
        caller = '__wrap_main_loop'
        self.attaching = True
        self.attach_loader(self.p.one_call(caller, 'do_bootefi_exec'))
        self.attaching = False
        self.m.reg_write(SP, TOP-0x200)
        self.m.reg_write(q.fw.LR, CODE)
        self.stopped = False
        self.m.emu_start(self.p.one_call(caller, 'efi_init_obj_list'), 0, count=15_000_000)
        need(self.stopped and not self.pending and self.hid_reads == 1, 'Incomplete board replay')
        pc = self.r(PC)
        current = self.memory_map()
        need([v['type'] for v in self.requests] == [9, 0] and self.requests[0]['status'] == hx(0), 'Wrong allocation order')
        common = dict(pool_base=hx(self.base), pool_pages=self.n, before=initial, at_stop=current,
                      allocations=self.requests, publisher_status=hx(self.publish_rc), flow=self.events)
        if self.n == 1:
            need(pc == self.s('printf') and self.failure == ('SDMMC3 ACPI', OOR) and self.publish_rc == OOR and
                 self.requests[1]['status'] == hx(OOR) and self.acpi is None and self.query_rc is None and
                 self.events == ['efi_init_obj_list', 'efi_install_fdt', 'winprobe_install_acpi'] and
                 self.get(self.s('systab')+64) == 0 and not self.timer_events and not self.flushes and
                 self.frees == [dict(address=hx(self.base), status=hx(0))] and role(current, self.base) == 7 and
                 current['key'] > initial['key'] and self.m.mem_read(self.base, PAGE) == bytes([0xa5])*PAGE,
                 'Failed second allocation left a table, reserved page, write, or running loader')
            return dict(**common, stopped_at=self.failure[0], rollback_frees=self.frees, acpi_registered=False,
                        after_stop_probe=self.exact_page_probe(self.base, current, reusable=True))
        need(pc == self.s('do_bootefi_exec') and self.events[-1] == 'do_bootefi_exec' and self.query_rc == hx(q.fw.NF) and
             self.publish_rc == 0 and self.failure is None and not self.frees and self.acpi ==
             tuple(int(row['address'], 16) for row in self.requests) and self.flushes == [(self.acpi[1], self.acpi[1]+PAGE)] and
             len(self.timer_events) == 1 and current['key'] > initial['key'], 'Unexpected dispatch state')
        info = self.inspect_published(current, reference)
        protections = [self.exact_page_probe(addr, current, reusable=False) for addr in self.acpi]
        need(self.inspect_published(current, reference) == info, 'Rejected allocation changed the published evidence')
        return dict(**common, stopped_at='windows_dispatch', published=info, after_stop_probes=protections)


def measure():
    p = Packed(OUT/IMAGE, OUT/'firmware.nm')
    meta = q.pinned(OUT/'verification.json', q.BUILD)
    name = '2026-12-07' + q.SERIES + 'boot.json'
    screen = q.pinned(q.HERE.parent/('2026-12-07' + q.SERIES + 'efi.json'), q.SCREEN_SHA)
    q.bind(screen, q.pinned(q.HERE.parent/name, q.DEC7_SHA), name, q.DEC7_SHA, p, meta)
    tree = q.device_tree(OUT/IMAGE, p, meta['layout'])
    ref, = [v['madt_sha256'] for v in meta['passive_acpi_control_replay'] if v['case'] == 'no-resident' and v['installed']]
    cases = [Reservation(p, tree, addr, n).run(ref) for addr, n in ((0xa2000000, 8), (0xa2400000, 2), (0xa2400000, 1))]
    need(cases[0]['published']['parking'] != cases[1]['published']['parking'], 'Relocation control not distinct')
    return dict(schema='mocha-cpu0-efi-reservation/1', image_sha256=p.digest, map_sha256=p.map_hash,
                transfer_sha256=q.DEC7_SHA, screen_sha256=q.SCREEN_SHA, tree_sha256=q.sha(tree), cases=cases,
                limits='Only the LMB arena and board/service inputs are fixtures. The allocator, map updater/reader, publisher and error branch run from the held image. This is not a field memory map, an ExitBootServices run or evidence of a resident AP.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    result = measure()
    if parser.parse_args().verify:
        need(json.loads(regular(RESULT).read_bytes()) == result, 'Stored parking reservation differs')
        print('Verified two relocated CPU0 reservations and single-page rollback:', result['image_sha256'])
    else:
        print(json.dumps(result, sort_keys=True, indent=2))
