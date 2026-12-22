"""Execute the first PCM iteration through the candidate helper's return instruction."""
from collections import Counter
import struct

from unicorn import UC_HOOK_CODE
from evidence import DATA, GUARD, LR, R0, R1, R2, R3, R7, SP, STOP, TOP, eq, execute, guid, host, hx, machine, put, words
from route_bridge import LiveRoute

LOCAL = '9a82a7db-3ebb-41b4-83ba-18b7311718fc'
DEVICE = '233164c8-1b2c-4c7d-bc68-b671687a2567'
KEYS = {LOCAL: 'local', DEVICE: 'device'}
EMPTY = ('VT_EMPTY', None)
WAVE_ID = 'fixture:audio/Wave'  # Opaque synthetic ID, not an endpoint or physical device path.
DENIED = 0x80030005  # STG_E_ACCESSDENIED, modeled read-only property store
SCENARIOS = {
    'empty':          (EMPTY, EMPTY, False),
    'empty-readonly': (EMPTY, EMPTY, True),
    'stale-readonly': (('VT_UI4', 1), EMPTY, True),
    'typed-equal':    (('VT_UI4', 0), ('VT_LPWSTR', WAVE_ID), False),
    'typed-stale':    (('VT_UI4', 1), ('VT_LPWSTR', 'fixture:audio/PreviousWave'), False),
}
SLOTS = {'private': {3: 'route'}, 'list': {4: 'get-part', 2: 'release'},
         'part': {4: 'local-id', 12: 'topology', 2: 'release'},
         'topology': {8: 'device-id', 2: 'release'}, 'store': {5: 'get', 6: 'set', 7: 'commit'}}
TRACE = (0x1b81e, 0x19abc, 0x19be2, 0x19be4, 0x19c26, 0x19c6a, 0x19cae, 0x19cf0,
         0x19d20, 0x19dc2, 0x19dee, 0x19e04, 0x19f6a, 0x19f70, 0x19f82, 0x1a03e)
CALLER = DATA+0x200


class BuilderRun:
    def __init__(self, builder, crt, make_route, normal, cache, alternate=None):
        self.builder, self.crt, self.make_route = builder, crt, make_route
        self.normal, self.alternate = normal, alternate
        self.u = u = machine(builder, crt)  # MMDevAPI has the same preferred base; use a separate CPU.
        self.live = None
        self.stubs, self.objects, self.by_key, self.strings = {}, {}, {}, {}
        self.next_object, self.next_string = DATA+0x1000, DATA+0x3000
        self.ops, self.part_calls, self.releases = [], [], []
        self.pc = Counter()
        local, dev, self.readonly = SCENARIOS[cache]
        self.store = {'local': local, 'device': dev}
        self.initial = self.store.copy()
        self.private = self.proxy('private', None)
        self.store_ptr = self.proxy('store', None)
        for name in (b'PropVariantClear', b'CoTaskMemFree'):
            put(u, builder.imports[name], self.stub(name.decode(), 0))
        put(u, builder.imports[b'wcscmp'], crt.exports[b'wcscmp'])
        eq(builder.words(0x632dc), (builder.base+0x632dc,), 'stock inactive tracing sentinel')
        eq(builder.words(0x694cc), (builder.base+0x21981,), 'stock image indirect-call thunk')
        # Start at the original first tag load/call with the outer frame's two ordinary inputs.
        u.reg_write(R7, CALLER)
        put(u, CALLER+8, self.store_ptr)
        put(u, CALLER+0x38, self.private, 0xfefefefe, GUARD)
        u.hook_add(UC_HOOK_CODE, self.trace)

    def stub(self, name, obj):
        addr = STOP+8*(1+len(self.stubs))
        self.stubs[addr] = (name, obj)
        self.u.mem_write(addr, bytes.fromhex('7047'))  # Thumb BX LR, outside both PE images
        return addr|1

    def proxy(self, iface, remote):
        key = (iface, remote)
        if key not in self.by_key:
            p = self.next_object
            self.next_object += 0x80
            eq(self.next_object < DATA+0x3000, True, 'separate interface arena')
            self.objects[p] = key
            self.by_key[key] = p
            put(self.u, p, p+4)
            for slot, name in SLOTS[iface].items():
                put(self.u, p+4+4*slot, self.stub(name, p))
        return self.by_key[key]

    def string(self, value):
        ptr = self.next_string
        raw = value.encode('utf-16-le')+bytes(2)
        self.next_string += (len(raw)+7)&~7
        eq(self.next_string < DATA+0x4000, True, 'separate string arena')
        self.u.mem_write(ptr, raw)
        self.strings[ptr] = value
        return ptr

    def value(self, p):
        vt, z1, z2, z3, payload, tail = struct.unpack('<4H2I', self.u.mem_read(p, 16))
        eq((z1,z2,z3,tail), (0,0,0,0), 'normal scalar PROPVARIANT layout')
        if vt == 0:
            eq(payload, 0, 'empty union payload')
            return EMPTY
        if vt == 19:
            return ('VT_UI4', payload)
        eq(vt, 31, 'wide string variant')
        text = self.strings[payload]
        raw = text.encode('utf-16-le')+bytes(2)
        eq(bytes(self.u.mem_read(payload, len(raw))), raw, 'owned wide string including terminator')
        return ('VT_LPWSTR', text)

    def get_or_set(self, method, key, pv, site):
        u = self.u
        fmtid = guid(u.mem_read(key,16))
        eq(words(u,key+16), (1,), 'PCM PROPERTYKEY pid')
        name = KEYS[fmtid]
        status = 0
        if method == 'get':
            eq(self.value(pv), EMPTY, 'fresh PROPVARIANT at GetValue')
            vt, val = self.store[name]
            if vt == 'VT_UI4': put(u, pv, 19, 0, val, 0)
            if vt == 'VT_LPWSTR': put(u, pv, 31, 0, self.string(val), 0)
        else:
            status = DENIED if self.readonly else 0
            if not status:
                self.store[name] = self.value(pv)  # copy; never hold the caller's LPWSTR pointer
        vt, val = self.value(pv)
        self.ops.append(dict(call=method, key=name, vt=vt, value=val, hresult=hx(status), site=hex(site)))
        return status

    def route(self, fmt, out):
        eq((self.live, words(self.u, out)), (None, (0,)), 'one real route, initialized out pointer')
        self.live = live = self.make_route(fmt)
        put(self.u, out, self.proxy('list', live.result) if live.result else 0)
        return live.hr

    def callback(self, method, obj):
        u = self.u
        a,b,c,d = [u.reg_read(reg) for reg in (R0,R1,R2,R3)]
        site = (u.reg_read(LR)&~1)-2-self.builder.base  # 16-bit BLX Rn at each modeled call site
        if method == 'CoTaskMemFree':
            self.strings.pop(a)
            return 0
        if method == 'PropVariantClear':
            if self.value(a)[0] == 'VT_LPWSTR': self.strings.pop(words(u,a+8)[0])
            u.mem_write(a,bytes(16))
            return 0
        eq(a,obj,'This on actual interface call')
        iface, remote = self.objects[obj]
        if method == 'route':
            eq((site,c,d), (0x19be2,64,0), 'normal private route ABI')
            raw = bytes(u.mem_read(b,c))
            eq(raw, self.normal, 'PCM input constructed by the held helper')
            return self.route(raw, words(u,u.reg_read(SP))[0])
        if method in ('get','set'):
            return self.get_or_set(method, b, c, site)
        live = self.live
        r = live.r
        if method == 'get-part':
            eq((b, remote), (0, live.result), 'Builder asks actual returned list for index zero')
            ptr = live.read_out(remote, 4, b)
            eq(ptr, live.members[b], 'Builder receives same part identity as independent inspection')
            self.part_calls.append(['GetPart', b, r.key[ptr][0]])
            put(u, c, self.proxy('part', ptr))
        elif method == 'local-id':
            number = live.read_out(remote, 4)
            self.part_calls.append(['GetLocalId', r.key[remote][0], number])
            put(u, b, number)
        elif method == 'topology':
            ptr = live.read_out(remote, 12)
            self.part_calls.append(['GetTopologyObject', r.key[remote][0], r.key[ptr][0]])
            put(u, b, self.proxy('topology', ptr))
        elif method == 'device-id':
            eq(r.key[remote], ('Wave','topology'), 'device ID fixture only on actual selected topology')
            self.part_calls.append(['GetDeviceId', r.key[remote][0], WAVE_ID])
            put(u, b, self.string(WAVE_ID))
        elif method == 'release':
            n = r.com(remote, 2)
            self.releases.append(iface)
            return n
        else:
            raise AssertionError('unexpected normal call: '+method)
        return 0

    def trace(self, u, address, size, unused):
        if address in self.stubs:
            u.reg_write(R0, self.callback(*self.stubs[address]))
        elif address == (self.crt.exports[b'wcscmp']&~1):
            self.pc['wcscmp'] += 1
        elif address-self.builder.base in TRACE:
            self.pc[hex(address-self.builder.base)] += 1
            if address == self.builder.base+0x19be4:
                lp = words(u,u.reg_read(R7)+0x20)[0]
                eq((u.reg_read(R0), self.objects[lp] if lp else None),
                   (self.live.hr, ('list', self.live.result) if self.live.result else None),
                   'returned route HRESULT and live list consumed unchanged by Builder')

    def run(self):
        u, base = self.u, self.builder.base
        if self.alternate is None:
            execute(u, base+0x1b800, base+0x1b822)
        else:
            # The stock helper does NOT issue a 104-byte query. Test its common post-call suffix
            # with the actual normally accepted 48-kHz result, not a replacement short-query result.
            execute(u, base+0x1b800, base+0x19be2)
            b,c,d = [u.reg_read(k) for k in (R1,R2,R3)]
            eq((bytes(u.mem_read(b,c)),c,d), (self.normal,64,0), 'unchanged setup in suffix control')
            hr = self.route(self.alternate, words(u,u.reg_read(SP))[0])
            u.reg_write(R0, hr)
            execute(u, base+0x19be4, base+0x1b822)
        eq((u.reg_read(SP), u.reg_read(R7), words(u,CALLER+0x38)[0], words(u,CALLER+0x40)[0]),
           (TOP, CALLER, self.private, GUARD), 'returned to caller with stack/frame and out neighbors intact')
        ptr = words(u,CALLER+0x3c)[0]
        hr = u.reg_read(R0)
        returned = None
        if ptr:
            iface, remote = self.objects[ptr]
            eq((iface,remote), ('part', self.live.members[0]), 'helper handed caller original part zero')
            returned = self.live.r.key[remote][0]
            eq(self.live.r.com(remote,2), 1, 'harness caller releases only the transferred reference')
        self.live.clean()
        eq(self.strings, {}, 'all modeled task strings released')
        return dict(route=self.live.evidence, helper_hresult=hx(hr), returned_part=returned,
                    part_calls=self.part_calls, property_calls=self.ops, helper_releases=self.releases,
                    store_before={k:list(v) for k,v in self.initial.items()},
                    store_after={k:list(v) for k,v in self.store.items()}, markers=dict(self.pc))
