"""Replay one actual Builder three-tag loop on a fresh, already connected endpoint fixture."""
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / 'audio-builder-host-cache'), str(HERE.parent / 'audio-path-decision')]
from evidence import GUARD, LR, NOT_FOUND, PC, R0, R1, R2, R3, R5, R7, SP, STOP, TOP, digest, eq, hx, put, words
from helper_replay import BuilderRun, CALLER
from unicorn.arm_const import UC_ARM_REG_R8 as R8

TAGS = (1, 0x92, 0x164)
LOOP, CALL, RETURN, END_PASS = 0x1b800, 0x1b81e, 0x1b822, 0x1b874
NEXT_SEARCH, CLEANUP = 0x1e9d8, 0x1cbba


class TagLoop(BuilderRun):
    def __init__(self, builder, crt, make_route, normal, cache):
        self.routes, self.domain, self.owner = [], {}, {}
        self.attempts, self.finished_at = [], None
        super().__init__(builder, crt, make_route, normal, cache)
        eq(struct.unpack_from('<3H', builder.image, 0xe47c), TAGS, 'pinned tag table')
        eq((words(self.u, CALLER+0x10), words(self.u, CALLER+0x1c), words(self.u, CALLER+0x104)),
           ((0,), (0,), (0,)), 'fresh outer frame: no retained part/no success')
        self.u.reg_write(R8, builder.base+0x694cc)  # as loaded by the caller before this loop

    def proxy(self, iface, remote):
        if remote is None:
            return super().proxy(iface, None)
        # Each native route has its own address space. Equal guest pointers from different
        # calls cannot alias the first retained part in the outer Builder address space.
        live = self.live
        p = super().proxy(iface, (self.domain[live], remote))
        if p not in self.owner:
            self.objects[p] = (iface, remote)
            self.owner[p] = live
            if iface == 'part':
                put(self.u, p+4+4, self.stub('addref', p))
        return p

    def part(self, p):
        if not p:
            return None
        iface, remote = self.objects[p]
        eq(iface, 'part', 'retained interface type')
        live = self.owner[p]
        eq(remote, live.members[0], 'original list member at index zero')
        return dict(tag=self.domain[live], name=live.r.key[remote][0])

    def callback(self, method, obj):
        u = self.u
        site = (u.reg_read(LR) & ~1)-2-self.builder.base
        if method == 'route':
            eq((u.reg_read(R0), obj, site, u.reg_read(R2), u.reg_read(R3)),
               (self.private, self.private, 0x19be2, 64, 0), 'Builder private route call ABI')
            raw = bytes(u.mem_read(u.reg_read(R1), 64))
            out, = words(u, u.reg_read(SP))
            eq(words(u, out), (0,), 'fresh native list out parameter')
            row = self.attempts[-1]
            tag = row['tag']
            eq((raw[:4], raw[16:32], raw[32:36], raw[36:]),
               (self.normal[:4], self.normal[16:32], struct.pack('<I', tag), self.normal[36:]),
               'stock helper supplied the requested KS subtype and specifier')
            # Do not normalize the rest of the buffer. The route and miniport consume these bytes.
            live = self.live = self.make_route(raw)
            self.routes.append(live)
            self.domain[live] = tag
            row.update(format_sha256=digest(raw), header_dwords=list(struct.unpack_from('<4I', raw)),
                       route=live.evidence)
            put(u, out, self.proxy('list', live.result) if live.result else 0)
            return live.hr
        if obj not in self.owner:
            return super().callback(method, obj)
        prev = self.live
        self.live = live = self.owner[obj]
        try:
            if method == 'addref' or site in (0x1b842, 0x1b856, 0x1b872):
                eq((u.reg_read(R0), self.objects[obj][0]), (obj, 'part'), 'outer IPart This')
                permitted = {0x1b842: ('addref', 1), 0x1b856: ('release', 2), 0x1b872: ('release', 2)}
                name, slot = permitted[site]
                eq(method, name, 'outer part reference call')
                count = live.r.com(self.objects[obj][1], slot)
                self.attempts[-1]['outer_refs'].append(dict(method=name, site=hex(site), part=self.part(obj), count=count))
                return count
            return super().callback(method, obj)
        finally:
            self.live = prev

    def trace(self, u, address, size, unused):
        off = address - self.builder.base
        if off == CALL:
            tag, n = u.reg_read(R2), len(self.attempts)
            eq((tag, u.reg_read(R7), u.reg_read(SP), u.reg_read(R1), u.reg_read(R3), words(u, TOP)),
               (TAGS[n], CALLER, TOP, self.private, self.store_ptr, (CALLER+0x3c,)), 'real caller pass')
            self.attempts.append(dict(tag=tag, outer_refs=[]))
            self.begins = len(self.ops), len(self.part_calls), len(self.releases)
        elif off == RETURN:
            n, m, k = self.begins
            ptr, = words(u, CALLER+0x3c)
            self.attempts[-1].update(helper_hresult=hx(u.reg_read(R0)), returned=self.part(ptr),
                                     store_calls=self.ops[n:], part_calls=self.part_calls[m:],
                                     helper_releases=self.releases[k:])
        elif off == END_PASS:
            held, = words(u, CALLER+0x10)
            eq(words(u, CALLER+0x104), (held,), 'outer part mirrors agree')
            self.attempts[-1].update(held_after=self.part(held), any_success_after=words(u, CALLER+0x1c)[0])
        elif off in (NEXT_SEARCH, CLEANUP):
            self.finished_at = off
            u.emu_stop()
            return
        super().trace(u, address, size, unused)

    def run_loop(self):
        u, base = self.u, self.builder.base
        u.emu_start((base+LOOP)|1, STOP, count=150000)
        eq(u.reg_read(PC)-base, self.finished_at, 'bounded stock loop reached a known successor')
        eq([r['tag'] for r in self.attempts], list(TAGS), 'all three calls, even after PCM success')
        eq((len(self.routes), [self.pc[hex(x)] for x in (CALL, 0x19abc, 0x19be2, 0x19be4, 0x1a03e)]),
           (3, [3]*5), 'three complete helpers without injected returns')
        eq((u.reg_read(R7), u.reg_read(SP), words(u, CALLER+0x38), words(u, CALLER+0x40)),
           (CALLER, TOP, (self.private,), (GUARD,)), 'outer frame, stack and neighbors intact')
        held, = words(u, CALLER+0x10)
        selected = self.part(held)
        if self.finished_at == NEXT_SEARCH:
            eq((bool(held), u.reg_read(R0), u.reg_read(LR)), (True, held, (base+0x1b8ca)|1),
               'original caller forwarded the retained IPart into its next search')
            where, hr = 'next_optional_search', None
            live = self.owner[held]
            eq(live.r.com(self.objects[held][1], 2), 1, 'harness releases the one live outer reference')
        else:
            eq((self.finished_at, held, u.reg_read(R5)), (CLEANUP, 0, NOT_FOUND), 'no route: stock cleanup HRESULT')
            where, hr = 'error_cleanup', hx(u.reg_read(R5))
        for live in self.routes:
            live.clean()
        eq(self.strings, {}, 'no outstanding task strings')
        return dict(attempts=self.attempts, successor=where, successor_rva=hex(self.finished_at),
                    cleanup_hresult=hr, retained_part=selected, store_before=self.initial,
                    store_after=self.store, route_refs_balanced=True)
