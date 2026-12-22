"""A live private-route return for one ordinary 15035 Builder tag iteration.

Pointers belong to this instance's MMDevAPI address space. The caller forwards
GetPart/AddRef/Release there, then calls clean() after its last owned reference.
"""
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
TRIAD = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(TRIAD / 'audio-path-decision'), str(TRIAD / 'audio-builder-host-cache')]

from evidence import GUARD, SP, digest, eq, host, hx, words
from inputs import AUDIO as KSDATAFORMAT_TYPE_AUDIO, PCM, WFX
from path_replay import PRIVATE, RAW, RESULT, PathReplay
from route_bridge import LiveRoute


class _TagPath(PathReplay):
    def device_io(self):
        u = self.cpu
        buf, cap, out_size = words(u, u.reg_read(SP), 3)
        super().device_io()  # Execute the matching miniport proposal; supply only the modeled I/O boundary.
        event = self.events[-1]
        if event['op'] == host.RDATA:
            # Observe the delivered range list before the native matcher consumes and frees it.
            n, = words(u, out_size)
            eq(n, cap, 'complete linked range reply')
            payload = bytes(u.mem_read(buf, n))
            size, count = struct.unpack_from('<II', payload)
            eq((size, count, payload[8:]), (n, 1, self.port.range), 'same miniport pin-0 range')
            event['range_list'] = dict(size=size, count=count, sha256=digest(payload),
                                       range_size=n - 8, range_sha256=digest(payload[8:]))


def _only_or_none(values):
    if not values:
        return None
    value, = values  # The fixed route has at most one software host pin.
    return value


class TagRoute(LiveRoute):
    """Run one stock route, without assuming that it reaches IsFormatSupported."""

    def __init__(self, mm, crt, dos, port, fields, fmt, scenario='connected'):
        if scenario not in ('connected', 'no-bridge-peer'):
            raise ValueError('unsupported Builder topology fixture: ' + repr(scenario))
        fmt = bytes(fmt)
        eq(len(fmt), 64, 'stock Builder tag probe length')
        size, = struct.unpack_from('<I', fmt)
        self.tag, = struct.unpack_from('<I', fmt, 32)
        eq((size, fmt[16:32], fmt[36:48], fmt[48:64]),
           (64, KSDATAFORMAT_TYPE_AUDIO, PCM[4:], WFX), 'Builder WAVE-tag header')
        eq(self.tag in (1, 0x92, 0x164), True, 'stock Builder WAVE tag')
        # The header stores leave bytes 4..15 untouched. Preserve the caller's bytes, not a template.
        r = self.r = _TagPath(mm, crt, dos, fmt, port, fields, scenario)
        eq(bytes(r.cpu.mem_read(RAW, len(fmt))), fmt, 'unchanged route input')
        self.hr = r.com(PRIVATE, 3, RAW, len(fmt), 0, RESULT)
        lo, self.result, hi = words(r.cpu, RESULT - 4, 3)
        eq((lo, hi), (GUARD, GUARD), 'IPartsList pointer guards')
        self.members, self.parts = [], []
        if self.result:
            self._inspect_parts(mm)

        # Keep an unreached format call distinct from a called method returning FALSE.
        format_calls = [p for p in r.decisions if 'format_hresult' in p]
        eq(len(format_calls), r.pcs[0x22860], 'format method entries and observed returns')
        decision = _only_or_none(format_calls)
        callback = _only_or_none(r.calls)
        proposal_hr = _only_or_none([hx(hr) for hr in r.proposal_hr])
        io = [dict(e, io_hresult=hx(hr)) for e, hr in zip(r.events, r.io_hr, strict=True)]
        eq((len(r.calls), len(r.proposal_hr)), (r.io.count(host.P),) * 2, 'observed proposal calls and returns')
        if callback is not None:
            eq(callback['format_sha256'], digest(fmt), 'miniport received actual Builder bytes')
        self.evidence = dict(scenario=scenario, tag=f'0x{self.tag:04x}', format_sha256=digest(fmt),
                             hresult=hx(self.hr), non_null=bool(self.result), parts=list(self.parts),
                             field_callback=callback, proposal_hresult=proposal_hr,
                             format_and_range_io=list(r.io), io=io,
                             format_hresult=decision['format_hresult'] if decision else None,
                             format_bool=decision['format_bool'] if decision else None,
                             predicates=r.decisions, declared_range_matches=[list(pair) for pair in r.range_results],
                             range_memcmp_calls=r.format_compares)

    def _inspect_parts(self, mm):
        r = self.r
        eq(words(r.cpu, self.result), (mm.base + 0x152c,), 'stock IPartsList vtable')
        count = self.read_out(self.result, 3)
        eq(0 < count <= 16, True, 'bounded normal route length')
        for i in range(count):
            part = self.read_out(self.result, 4, i)
            try:
                name, iface = r.key[part]
                eq(iface, 'part', 'native list member interface')
                self.parts.append(name)
                self.members.append(part)
            finally:
                r.com(part, 2)  # Release only our observer's GetPart; caller still owns the list.
