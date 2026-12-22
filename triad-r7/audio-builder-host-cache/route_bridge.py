"""Marshal normal COM calls between isolated Builder and MMDevAPI ARM address spaces."""
from evidence import DATA, GUARD, eq, guid, host, hx, put, words
from path_replay import PRIVATE, RAW, RESULT, SCRATCH, PathReplay


class LiveRoute:
    def __init__(self, mm, crt, dos, port, fields, fmt):
        r = self.r = PathReplay(mm, crt, dos, fmt, port, fields, 'connected')
        u = r.cpu
        # This is the actual Builder buffer for primary runs; PathReplay marshals an exact byte copy.
        eq(bytes(u.mem_read(RAW, len(fmt))), fmt, 'route input bytes')
        self.hr = r.com(PRIVATE, 3, RAW, len(fmt), 0, RESULT)
        lo, self.result, hi = words(u, RESULT-4, 3)
        eq((lo, hi), (GUARD, GUARD), 'route out pointer guards')
        self.parts = []
        self.members = []
        if self.result:
            eq(words(u, self.result)[0], mm.base+0x152c, 'stock IPartsList vtable')
            n = self.read_out(self.result, 3)
            eq(0 < n <= 16, True, 'bounded normal route length')
            for i in range(n):
                part = self.read_out(self.result, 4, i)
                self.members.append(part)
                name, typ = r.key[part]
                eq(typ, 'part', 'native list member interface')
                self.parts.append(name)
                r.com(part, 2)  # observer releases only its own GetPart reference
        cb, = r.calls
        self.evidence = dict(hresult=hx(self.hr), non_null=bool(self.result), parts=self.parts,
                             field_callback=cb, format_and_range_io=[e['op'] for e in r.events],
                             proposal_hresult=hx(r.proposal_hr[0]), format_bool=r.decisions[-1]['format_bool'])

    def read_out(self, obj, slot, *args):
        r = self.r
        put(r.cpu, SCRATCH-4, GUARD, 0xfefefefe, GUARD)
        eq(r.com(obj, slot, *args, SCRATCH), 0, 'route-side COM out-param HRESULT')
        lo, value, hi = words(r.cpu, SCRATCH-4, 3)
        eq((lo, hi), (GUARD, GUARD), 'route-side DWORD out-param')
        return value

    def clean(self):
        r = self.r
        eq((r.heap, r.locks, all(n == 1 for n in r.refs.values()), words(r.cpu, host.PART+0x20),
            r.locked, r.allocation, r.pending_error), ({}, {}, True, (1,), False, 0, None),
           'list released, returned part reference balanced, route environment clean')
