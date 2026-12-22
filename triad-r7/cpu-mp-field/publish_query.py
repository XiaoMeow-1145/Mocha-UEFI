#!/usr/bin/python3 -B
"""Replay ACPI publication, MP inventory and the Windows dispatch boundary in one guest."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
from uuid import UUID

import replay as fw
from ns_mode import DEC7_SHA, SCREEN_SHA, SERIES, bind
from observer_role import BUILD, pinned

HERE = Path(__file__).resolve().parent
RESULT = HERE / 'publish-query.json'
TABLE, BOX, FDT, HID = 0x20006000, 0x20007000, 0x21000000, 0x70000804
ACPI = UUID('8868e871-e4f1-11d3-bc22-0080c73c8881').bytes_le
BEFORE_EBS = UUID('8be0e274-3970-4b44-80c5-1ab9502f3bfc').bytes_le
MODES = ('gop_only', 'synthetic_mp', 'mp_count_error', 'four_enabled')
need = fw.need


def sha(data):
    return sha256(data).hexdigest()


def u32(data, off):
    return struct.unpack_from('<I', data, off)[0]


def u64(data, off):
    return struct.unpack_from('<Q', data, off)[0]


def device_tree(image, packed, layout):
    off = layout['dtb_offset']
    need(off == layout['page_bytes'] + packed.end - packed.base, 'FDT not at end of packed firmware')
    with image.open('rb') as f:
        f.seek(off)
        magic, size = struct.unpack('>II', f.read(8))
        need(magic == 0xd00dfeed and 40 <= size <= layout['image_bytes'] - off, 'Bad packed FDT extent')
        f.seek(off)
        tree = f.read(size)
    need(len(tree) == size and sha(tree) == layout['dtb_sha256'], 'FDT digest mismatch')
    return tree


class Joined(fw.Machine):
    def __init__(self, p, mode, tree, madt_hash, chip=0x4011):
        self.attaching = False
        super().__init__(p, mode)
        self.expected_madt = madt_hash
        self.stage_data, self.page_types, self.flushes, self.timer_events = {}, [], [], []
        self.publisher_calls = self.hid_reads = 0
        self.publisher_rc = None
        self.chip = chip
        m = self.m
        m.mem_map(FDT, (len(tree) + 4095) & -4096, fw.uc.UC_PROT_READ)
        m.mem_write(FDT, tree)
        self.put(fw.GD + 8, FDT)
        self.put(self.s('boot'), 17)
        m.mem_write(self.s('mocha_touch_hw') + 20, bytes((0x4a, 0)))
        m.mem_map(HID & -4096, 4096, fw.uc.UC_PROT_READ)
        self.put(HID, chip)
        m.mem_map(TABLE, 8192, fw.uc.UC_PROT_READ | fw.uc.UC_PROT_WRITE)
        m.mem_write(TABLE, b'\xa5' * 8192)
        m.hook_add(fw.uc.UC_HOOK_MEM_READ | fw.uc.UC_HOOK_MEM_WRITE, self.peripheral,
                   begin=0x40000000, end=0x7fffffff)
        m.hook_add(fw.uc.UC_HOOK_MEM_WRITE, self.after_publication, begin=TABLE, end=BOX+4095)
        for name, fn in (('efi_allocate_pages', self.pages), ('efi_create_event', self.event),
                         ('flush_dcache_range', self.flush)):
            self.hook(self.s(name), fn, True)

    def peripheral(self, machine, access, addr, size, value, user):
        need((access, addr, size) == (fw.uc.UC_MEM_READ, HID, 4), 'Unexpected peripheral access')
        self.hid_reads += 1

    def after_publication(self, machine, access, addr, size, value, user):
        need('published' not in self.stage_data, 'Guest wrote an already published table/parking page')

    def pages(self, kind, typ, count, ptr):
        i = len(self.page_types)
        need(i < 2 and (kind, typ, count) == (0, (9, 0)[i], 1), 'Unexpected page request')
        need(fw.STACK <= ptr <= fw.TOP - 8, 'Unexpected allocation output')
        self.m.mem_write(ptr, struct.pack('<Q', (TABLE, BOX)[i]))
        self.page_types.append(typ)
        return 0

    def event(self, kind, tpl, cb, context):
        sp = self.r(fw.SP)
        group, out = self.get(sp), self.get(sp+4)
        need((kind, tpl, cb, context) == (0x200, 8, self.s('winprobe_timer_before_ebs'), self.s('timer_probe_resources'))
             and bytes(self.m.mem_read(group, 16)) == BEFORE_EBS and fw.STACK <= out <= fw.TOP-4,
             'Unexpected pre-EBS timer registration')
        self.put(out, fw.RAM+0x1000)
        self.timer_events.append((kind, tpl))
        return 0

    def flush(self, start, end, *_):
        self.flushes.append((start, end))
        return 0

    def snapshot(self, label):
        m, st = self.m, self.s('systab')
        entries = self.get(st + 68)
        need(self.get(st+64) == 1 and self.allocations.get(entries) == 320 and
             bytes(m.mem_read(entries, 16)) == ACPI and self.get(entries+16) == TABLE,
             label + ': missing ACPI configuration table in linked EFI registry')
        page = bytes(m.mem_read(TABLE, 4096))
        park = bytes(m.mem_read(BOX, 4096))
        rsdp = page[:36]
        need(rsdp[:8] == b'RSD PTR ' and rsdp[15] == 2 and u32(rsdp, 20) == 36 and
             sum(rsdp[:20]) % 256 == sum(rsdp) % 256 == 0, label + ': invalid RSDP')

        def sdt(addr):
            i = addr - TABLE
            need(0 <= i <= 4096 - 36, 'SDT header outside allocation')
            size = u32(page, i+4)
            need(36 <= size <= 4096-i, 'Bad SDT extent')
            data = page[i:i+size]
            need(sum(data) % 256 == 0, 'Invalid SDT checksum')
            return data

        rsdt, xsdt = sdt(u32(rsdp, 16)), sdt(u64(rsdp, 24))
        refs = [a for a, in struct.iter_unpack('<I', rsdt[36:])]
        need(rsdt[:4] == b'RSDT' and xsdt[:4] == b'XSDT' and refs == [a for a, in struct.iter_unpack('<Q', xsdt[36:])],
             'ACPI roots differ')
        tables = [sdt(a) for a in refs]
        need([t[:4] for t in tables] == [b'FACP', b'APIC', b'GTDT', b'SSDT'], 'Unexpected root members')
        madt = tables[1]
        g, d = madt[44:120], madt[120:]
        need(sha(madt) == self.expected_madt and len(madt) == 144 and g[:2] == bytes((11, 76)) and
             [u32(g, k) for k in (4, 8, 12, 16)] == [0, 0, 1, 1] and
             [u64(g, k) for k in (24, 32, 68)] == [BOX, 0x50042000, 0] and
             d[:2] == bytes((12, 24)) and u64(d, 8) == 0x50041000 and d[20] == 2,
             label + ': not the reference single enabled GICC plus GICD')
        need(park == b'\xff'*4 + bytes(4092), label + ': not the cold CPU0 parking page')
        data = (page, park, madt)
        need(label not in self.stage_data and (not self.stage_data or self.stage_data['published'] == data),
             label + ': already observed or ACPI bytes changed')
        self.stage_data[label] = data

    def publisher(self, out, timer, usb, *_):
        need(not self.publisher_calls and fw.STACK <= out <= fw.TOP-16 and fw.STACK <= timer <= fw.TOP-4
             and usb == 0 and self.get(self.s('systab')+64) == 0, 'Unexpected publisher entry')
        self.publisher_calls += 1
        self.events.append('winprobe_install_acpi')

        def returned(rc):
            self.publisher_rc = rc
            if self.chip != 0x4011:
                need(rc == 0x80000003, 'Wrong-board publisher did not refuse')
                return
            need(rc == 0 and (self.hid_reads, self.page_types, self.flushes, self.timer_events) ==
                 (1, [9, 0], [(BOX, BOX+4096)], [(0x200, 8)]) and
                 struct.unpack('<QQ', self.m.mem_read(out, 16)) == (TABLE, BOX), 'Publisher completion differs')
            self.snapshot('published')
        self.after(returned)

    def hook(self, addr, fn, replace=False):
        # The archived loader fixture replaces the entire publisher. Observe that one entry instead.
        if self.attaching and replace and addr == self.s('winprobe_install_acpi'):
            super().hook(addr, self.publisher)
        else:
            super().hook(addr, fn, replace)

    def attach_loader(self, dispatch_site):
        self.attaching = True
        try:
            super().attach_loader(dispatch_site)
        finally:
            self.attaching = False

    def inventory(self, *args):
        self.snapshot('query_entry')
        super().inventory(*args)

    def method(self, slot, this, b, c, reserved):
        if self.mode != 'four_enabled':
            return super().method(slot, this, b, c, reserved)
        need(self.inventory_active and this == fw.VTABLE and self.r(fw.SP) % 8 == 0 and slot in (0, 1, 6),
             'Unexpected four-CPU service method')
        def output(ptr, n, align):
            need(fw.STACK <= ptr <= fw.TOP-n and ptr % align == 0, 'Wrong output pointer')
            return ptr
        if slot == 0:
            need(b != c, 'Aliased MP counts')
            self.put(output(b, 4, 4), 4); self.put(output(c, 4, 4), 4)
            self.methods.append('GetNumberOfProcessors')
        elif slot == 6:
            self.put(output(b, 4, 4), 0); self.methods.append('WhoAmI')
        else:
            need(b < 4 and bytes(self.m.mem_read(output(c, 48, 8), 48)) == bytes(48), 'Bad MP record request')
            self.m.mem_write(c, struct.pack('<Q4I', b, 7 if not b else 6, 0, b, 0))
            self.methods.append('GetProcessorInfo:%d' % b)
        return 0

    def run_to_dispatch(self, start, dispatch):
        self.install()
        self.attach_loader(dispatch)
        if self.chip != 0x4011:
            # Stop at the caller's first error console message, after its real status branch.
            def on_printf(fmt, *_):
                if self.string(fmt).startswith('Diagnostic stopped at '):
                    need(self.string(self.r(fw.REG[1])) == 'SDMMC3 ACPI' and
                         self.r(fw.REG[2]) == 0x80000003, 'Unexpected failing loader stage')
                    self.stop()
            self.hook(self.s('printf'), on_printf)
        # The joined path runs the linked libfdt traversal as well as the MP query.
        self.m.reg_write(fw.SP, fw.TOP - 0x200)
        self.m.reg_write(fw.LR, fw.CODE)
        self.stopped = False
        self.m.emu_start(start, 0, count=15_000_000)
        need(self.stopped and not self.pending, f'{self.mode}: incomplete joined path at {self.r(fw.PC):#x}')
        if self.chip != 0x4011:
            need(self.r(fw.PC) == self.s('printf') and self.publisher_rc == 0x80000003 and self.query_rc is None
                 and not self.stage_data and not self.methods and self.m.mem_read(TABLE, 8192) == bytes([0xa5])*8192
                 and not self.page_types and not self.flushes and not self.timer_events and self.get(self.s('systab')+64) == 0
                 and self.events == ['efi_init_obj_list', 'efi_install_fdt', 'winprobe_install_acpi'],
                 'Wrong-board control reached ACPI allocation, inventory or dispatch')
            return dict(publisher_rc=fw.hx(self.publisher_rc), stopped_at='SDMMC3 ACPI', query_reached=False,
                        windows_dispatch_reached=False, pages_allocated=len(self.page_types))
        need(self.r(fw.PC) == self.s('do_bootefi_exec') and self.events == [
            'efi_init_obj_list', 'efi_install_fdt', 'winprobe_install_acpi', 'RAM blkmap',
            'RAM ESP /EFI/BOOT/BOOTARM.EFI', 'LoadImage', 'video_sync_all', 'query', 'query_return',
            'video_sync_all', 'udelay(15000000)', 'do_bootefi_exec'], 'Wrong guest flow')
        self.snapshot('windows_dispatch')
        query = ''.join(self.text).splitlines()
        begin = query.index('begin schema=mp-query/1 phase=pre-ebs r6_binding=none')
        inventory = query[begin:-1]
        if self.mode == 'four_enabled':
            methods = ['GetNumberOfProcessors', 'WhoAmI'] + ['GetProcessorInfo:%d' % i for i in range(4)]
            rc = 0
            need('count status=0x00000000 total=0x00000004 enabled=0x00000004' in inventory and
                 'summary queried=0x00000004 read=0x00000004 enabled_seen=0x00000004 bsp_seen=0x00000001 truncated=0 caller_bsp=yes' in inventory and
                 inventory[-1] == 'end result=complete rc=0x00000000', 'Four enabled CPUs not reported')
        else:
            expected, rc, methods = fw.expected(self.mode, self.expected_ifaces)
            need(inventory == expected, 'Integrated query transcript differs from isolated query')
        need(self.query_rc == fw.hx(rc) and self.methods == methods and self.delay_us == 15_000_000 and
             query[-1] == 'Mocha R7 | query rc=%08x | Windows continues in 15 seconds' % rc, 'Wrong query result')
        need(self.lookups == [(name, fw.hx(0 if iface else fw.NF), fw.hx(iface or 0))
                              for name, iface in zip(('GOP', 'MP'), self.expected_ifaces)], 'Wrong protocol lookup')
        page, park, madt = self.stage_data['windows_dispatch']
        return dict(query=inventory, query_rc=self.query_rc, mp_methods=self.methods,
                    observations=list(self.stage_data), madt_sha256=sha(madt), acpi_page_sha256=sha(page),
                    parking_page_sha256=sha(park), page_types=self.page_types, enabled_giccs=1,
                    uid=0, declared_mpidr=0, pages_unchanged=True, reached_windows_dispatch=True)


def measure():
    image = fw.OUT / fw.IMAGE
    p = fw.Packed(image, fw.OUT / 'firmware.nm')
    meta = pinned(fw.OUT / 'verification.json', BUILD)
    name = '2026-12-07' + SERIES + 'boot.json'
    screen = pinned(HERE.parent / ('2026-12-07' + SERIES + 'efi.json'), SCREEN_SHA)
    bind(screen, pinned(HERE.parent/name, DEC7_SHA), name, DEC7_SHA, p, meta)
    tree = device_tree(image, p, meta['layout'])
    by_case = {row['case']: row for row in meta['passive_acpi_control_replay']}
    hashes = {by_case[key]['madt_sha256'] for key in ('no-resident', 'two-unowned-residents', 'three-unowned-residents')}
    need(len(hashes) == 1 and not by_case['wrong-board']['installed'], 'Inconsistent archived publisher controls')
    digest = hashes.pop()
    caller = '__wrap_main_loop'
    start = p.one_call(caller, 'efi_init_obj_list')
    dispatch = p.one_call(caller, 'do_bootefi_exec')
    cases = {mode: Joined(p, mode, tree, digest).run_to_dispatch(start, dispatch) for mode in MODES}
    bad = Joined(p, 'four_enabled', tree, digest, chip=0x3511).run_to_dispatch(start, dispatch)
    need(all(len({v[key] for v in cases.values()}) == 1 for key in ('madt_sha256', 'acpi_page_sha256', 'parking_page_sha256')),
         'Published pages differ across protocol populations')
    field = screen['observed_lines']
    need(cases['gop_only']['query'] == field[field.index('begin schema=mp-query/1 phase=pre-ebs r6_binding=none'):-1]
         and screen['reader_interpretation']['mp_methods_called'] is False and
         all(screen['outcomes_unobserved_in_this_capture'][k] is None for k in
             ('predecessor_identity_and_contract', 'secondary_core_entry_and_handoff', 'windows_per_core_scheduling')),
         'Field evidence boundary changed')
    return dict(schema='mocha-cpu-publish-query/1', image_sha256=p.digest, map_sha256=p.map_hash,
                tree_sha256=sha(tree), transfer_sha256=DEC7_SHA, screen_sha256=SCREEN_SHA, photo_ref=screen['photo_refs'][0],
                cases=cases, wrong_board_with_four_cpu_service=bad,
                limits='Host firmware instruction replay with modeled board inputs, EFI allocation/timer, protocols and RAM loader services. Stop before Windows; no AP or physical hardware is run. The field photo is an EFI lookup, not a MADT capture.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    result = measure()
    if args.verify:
        need(result == json.loads(fw.regular(RESULT).read_bytes()), 'Stored integrated replay differs')
        print('Verified four protocol cases and the wrong-board control:', result['image_sha256'])
    else:
        print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == '__main__':
    main()
