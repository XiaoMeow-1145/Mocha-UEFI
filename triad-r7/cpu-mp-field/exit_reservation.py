#!/usr/bin/python3 -B
"""Follow the CPU0 reservation across a modeled EFI application exit, using the packed code."""
import argparse
import json
import struct
import zlib

import parking_reservation as r
from replay import IMAGE, LOADED, LR, OUT, SP, STACK, TOP, Packed, hx, need

q = r.q
RESULT = q.HERE / 'exit-reservation.json'
BAD_KEY, SHORT = 0x80000002, 0x80000005
# Out-of-scope service/hardware effects; do not skip the actual exit or event-list code.
BOUNDARIES = ('efi_variables_boot_exit_notify', 'bootm_disable_interrupts', 'eth_halt',
              'board_quiesce_devices', 'dm_remove_devices_active', 'efi_runtime_detach',
              'efi_set_watchdog', 'schedule', 'winprobe_runtime_trace_mark')


class Exit(r.Reservation):
    def hook(self, addr, fn, replace=False):
        # The publication fixture normally acknowledges event creation without installing it.
        if replace and addr == self.s('efi_create_event'):
            return super().hook(addr, self.register_event)
        return super().hook(addr, fn, replace)

    def register_event(self, kind, tpl, cb, context):
        sp = self.r(SP)
        group, dest = self.get(sp), self.get(sp+4)
        need((kind, tpl, cb, context) == (0x200, 8, self.s('winprobe_timer_before_ebs'),
                                          self.s('timer_probe_resources')) and STACK <= dest <= TOP-4
             and self.m.mem_read(group, 16) == q.BEFORE_EBS and not self.timer_events,
             'Unexpected pre-exit event request')

        def created(rc):
            need(rc == 0 and self.get(dest) == self.event_object != 0, 'Event was not installed')
            self.timer_events.append((kind, tpl))
        self.after(created)

    def allocate_pool(self, typ, size, dest, other):
        if typ == 4:
            need(self.r(LR) == self.p.one_call('efi_create_event', 'efi_allocate_pool') + 4
                 and 16 < size <= 256 and STACK <= dest <= TOP-4 and not hasattr(self, 'event_object'),
                 'Unexpected event allocation')
            self.event_object = self.alloc(size)
            self.put(dest, self.event_object)
            return 0
        return super().allocate_pool(typ, size, dest, other)

    def timer(self, obj, context, *_):
        need(obj == self.event_object and context == self.s('timer_probe_resources')
             and self.get(self.s('efi_tpl')) == 8 and self.get(self.s('entry_count')) == 0,
             'Wrong event callback or execution context')
        self.edges.append('modeled_timer_callback')
        return 0

    def public_map(self):
        st = self.s('systab')
        bs = self.get(st+60)
        need(bs != 0 and self.get(bs+40) == self.s('efi_get_memory_map_ext'), 'GetMemoryMap unavailable')
        fn = self.get(bs+40)

        def get(size, dest):
            self.put(r.CONTROL, size, 0xabababab, 0, 0)
            self.put(TOP-0x200, r.CONTROL+12)
            return self.call(fn, r.CONTROL, dest, r.CONTROL+4, r.CONTROL+8)

        need(get(0, 0) == SHORT and self.get(r.CONTROL+4) == 0xabababab, 'Map sizing changed key')
        size = self.get(r.CONTROL)
        need(0 < size <= 512 and size % 40 == 0, 'Unexpected map size')
        self.m.mem_write(r.BUF-8, b'\xa5'*(size+16))
        need(get(size, r.BUF) == 0 and self.get(r.CONTROL) == size and self.get(r.CONTROL+8) == 40
             and self.get(r.CONTROL+12) == 1 and self.m.mem_read(r.BUF-8, 8) == self.m.mem_read(r.BUF+size, 8)
             == b'\xa5'*8 and not self.get(self.s('entry_count')), 'Invalid public map return')
        return self.get(r.CONTROL+4), bytes(self.m.mem_read(r.BUF, size))

    def private_map(self):
        # This is host observation only. Never call a boot service after a successful exit.
        head = self.s('efi_mem')
        link = self.get(head+4)
        forward, rows, visited = head, [], set()
        while link != head:
            need(len(rows) < 16 and link not in visited and self.get(link) == forward, 'Broken descriptor list')
            visited.add(link)
            rows.append(bytes(self.m.mem_read(link+8, 40)))
            forward, link = link, self.get(link+4)
        need(self.get(head) == forward and rows, 'Invalid descriptor list head')
        return self.get(self.s('efi_memory_map_key')), b''.join(rows)

    def pages(self, mmap, ref):
        published = self.inspect_published(mmap, ref)
        return published, tuple(bytes(self.m.mem_read(a, r.PAGE)) for a in self.acpi)

    def check_exit(self, ref, recycle):
        boot = self.run(ref)
        need(boot['stopped_at'] == 'windows_dispatch' and len(self.timer_events) == 1, 'No Windows dispatch')
        st = self.s('systab')
        bs = self.get(st+60)
        fn = self.get(bs+128)
        need(bs and fn == self.s('efi_exit_boot_services') and self.call(self.s('__efi_exit_check')) == 1
             and not self.get(self.s('entry_count')), 'Cannot enter a modeled application context')
        initial = self.public_map()
        need(initial == self.private_map() and q.sha(initial[1]) == boot['at_stop']['sha256']
             and initial[0] == boot['at_stop']['key'], 'Public map and native descriptors disagree')
        original_pages = self.pages(boot['at_stop'], ref)
        keys = [initial[0]]
        if recycle:
            # Consume and release only the first free page. The map bytes return to their prior value.
            self.probing = True
            try:
                need(r.role(boot['at_stop'], self.base) == 7, 'No conventional control page')
                self.m.mem_write(r.CTX, struct.pack('<Q', self.base))
                need(self.call(self.get(bs+32), 2, 2, 1, r.CTX) == 0 and self.get(r.CTX) == self.base,
                     'Exact address control allocation failed')
                intermediate = self.public_map()
                need(intermediate == self.private_map() and intermediate[1] != initial[1], 'No map transition')
                need(self.call(self.get(bs+36), self.base, 0, 1) == 0, 'Control page not released')
                keys.append(intermediate[0])
            finally:
                self.probing = False
            stale = initial[0]
        else:
            stale = boot['before']['key']
        current = self.public_map()
        if recycle:
            keys.append(current[0])
            need(keys[0] < keys[1] < keys[2], 'Recycled allocation did not invalidate both prior keys')
        need(stale < current[0] and current == self.private_map() and current[1] == initial[1], 'Invalid stale-key control')
        need(self.pages(boot['at_stop'], ref) == original_pages, 'Control disturbed ACPI or parking page')
        self.edges = []
        self.hook(self.s('winprobe_timer_before_ebs'), self.timer, True)
        for name in BOUNDARIES:
            self.hook(self.s(name), lambda *_, n=name: self.edges.append(n) or 0, True)
        header_size = self.get(st+12)
        need(header_size == 72, 'Unexpected system table size')
        header = bytes(self.m.mem_read(st, header_size))
        rejected = self.call(fn, LOADED, stale)
        need(rejected == BAD_KEY and not self.edges and self.m.mem_read(st, header_size) == header and
             self.get(self.s('efi_tpl')) == 4 and not self.get(self.s('entry_count')) and
             self.public_map() == current and self.pages(boot['at_stop'], ref) == original_pages,
             'Stale key affected the published handoff')
        accepted = self.call(fn, LOADED, current[0])
        need(accepted == 0 and self.edges == ['modeled_timer_callback', *BOUNDARIES] and
             self.get(self.s('efi_tpl')) == 31 and not self.get(self.s('entry_count')) and
             self.m.mem_read(self.s('timers_enabled'), 1) == b'\x00', 'Incomplete accepted exit: ' + repr(self.edges))
        need(all(self.get(st+off) == 0 for off in (32,36,40,44,48,52,60)), 'Boot services or console still exposed')
        final = bytearray(self.m.mem_read(st, header_size))
        crc = struct.unpack_from('<I', final, 16)[0]
        struct.pack_into('<I', final, 16, 0)
        need(crc == zlib.crc32(final) and self.private_map() == current and self.pages(boot['at_stop'], ref) == original_pages,
             'System table checksum, descriptor list, ACPI page or CPU0 parking page changed unexpectedly')
        return dict(pool_base=hx(self.base), pool_pages=self.n, public_descriptors=boot['at_stop']['descriptors'],
                    map_sha256=q.sha(current[1]), allocation_roundtrip=recycle, keys_during_control=keys,
                    stale_key=stale, stale_status=hx(rejected), valid_key=current[0], valid_status=hx(accepted),
                    exit_callbacks=self.edges, boot_services_after=hx(self.get(st+60)), final_system_crc32=hx(crc),
                    published=original_pages[0], acpi_page_sha256=q.sha(original_pages[1][0]),
                    descriptors_and_published_pages_identical_after_exit=True)


def measure():
    packed = Packed(OUT/IMAGE, OUT/'firmware.nm')
    meta = q.pinned(OUT/'verification.json', q.BUILD)
    boot = '2026-12-07' + q.SERIES + 'boot.json'
    screen = q.pinned(q.HERE.parent/('2026-12-07' + q.SERIES + 'efi.json'), q.SCREEN_SHA)
    q.bind(screen, q.pinned(q.HERE.parent/boot, q.DEC7_SHA), boot, q.DEC7_SHA, packed, meta)
    tree = q.device_tree(OUT/IMAGE, packed, meta['layout'])
    ref, = [x['madt_sha256'] for x in meta['passive_acpi_control_replay'] if x['case'] == 'no-resident' and x['installed']]
    cases = [Exit(packed, tree, base, count).check_exit(ref, count > 2) for base, count in ((0xa2000000, 8), (0xa2400000, 2))]
    need(cases[0]['published']['parking'] != cases[1]['published']['parking'], 'No relocation control')
    return dict(schema='mocha-cpu0-exit-reservation/1', image_sha256=packed.digest, symbol_map_sha256=packed.map_hash,
                cases=cases, scope='Host execution of packed EFI map, publication, event-list and exit code. Application calls, pool, timer callback body and listed shutdown dependencies are modeled. No Windows execution, device or AP startup.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    report = json.dumps(measure(), indent=2, sort_keys=True) + '\n'
    if args.verify:
        need(r.regular(RESULT).read_bytes() == report.encode('ascii'), 'Stored exit comparison differs')
        print('Verified stale and current EFI exits at both CPU0 parking-page addresses.')
    else:
        print(report, end='')
