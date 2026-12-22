"""Connect the stock 15035 discovery and format methods to one started Wave miniport."""
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/'audio-builder-host-cache'), str(HERE.parent/'audio-path-decision')]
from evidence import FIELD, NOT_FOUND, builder_header, digest, dll, eq, host, hx, linked_fields, translate, words
from helper_replay import BuilderRun, WAVE_ID
from path_replay import RESULT, SELECTED, PathReplay
from route_bridge import LiveRoute


def images():
    field = FIELD['field']
    _, _, _, signed, archived = field.held()
    mp = field.checked(field.COMPANION.read_bytes(), field.MAP, 'signed companion')
    yield 'signed', signed, mp
    for label in ('control', 'candidate'):
        out = field.OUT / label
        raw, link = (out/'MochaAud.sys').read_bytes(), (out/'MochaAud.map').read_bytes()
        if label == 'control':
            eq((raw == archived, link == mp), (True, True), 'exact unsigned control and field map')
        else:
            eq((digest(raw), digest(field.map_records(link))),
               (FIELD['CANDIDATE'], FIELD['CANDIDATE_MAP_RECORDS']), 'field candidate and all symbol records')
        yield label, raw, link


class MissingPeer(LiveRoute):
    def __init__(self, mm, crt, dos, port, fields, fmt):
        self.r = PathReplay(mm, crt, dos, fmt, port, fields, 'no-bridge-peer')
        data = self.r.run_path()
        self.hr, self.result = int(data['hresult'], 16), words(self.r.cpu, RESULT)[0]
        eq((self.hr, self.result, data['field_callbacks'], data['io']),
           (NOT_FOUND, 0, [], []), 'no peer: stock walker never calls a format method')
        self.members = []
        self.evidence = dict(hresult=data['hresult'], non_null=data['non_null'], parts=data['parts'],
                             field_callback=None, format_and_range_io=[], proposal_hresult=None,
                             format_bool=None, connection_calls=data['connection_calls'])


class OsAudio:
    library_names = ('MMDevAPI.dll', 'msvcrt.dll', 'AudioEndpointBuilder.dll', 'ntdll.dll')

    def __init__(self, load=dll):
        self.mm, self.crt, self.builder, nt = (load(name) for name in self.library_names)
        self.dos = translate(nt)
        self.short = builder_header(self.builder)
        self.libraries = {k:v for k,v in FIELD['SHA'].items() if k.endswith('.dll')}

    def select(self, port, fields, cache, graph='connected'):
        bridge = {'connected': LiveRoute, 'no-bridge-peer': MissingPeer}[graph]
        def route(fmt):
            eq(fmt, self.short, 'unmodified format from the stock helper')
            return bridge(self.mm, self.crt, self.dos, port, fields, fmt)
        report = BuilderRun(self.builder, self.crt, route, self.short, cache).run()
        selected = None
        if report['helper_hresult'] == hx(0) and report['returned_part'] is not None:
            # COM device IDs are opaque fixture IDs, never parsed as hardware paths.
            eq(report['route']['parts'], SELECTED, 'returned connected host route')
            eq(report['returned_part'], 'Wave0', 'actual helper return')
            calls = report['part_calls']
            eq(calls, [['GetPart',0,'Wave0'], ['GetLocalId','Wave0',0],
                       ['GetTopologyObject','Wave0','Wave'], ['GetDeviceId','Wave',WAVE_ID]], 'returned part ownership')
            selected = dict(topology=calls[2][2], local_id=calls[1][2], device_id=calls[3][2])
        else:
            eq(report['returned_part'], None, 'no usable out-part on failure')
        return report, selected

    def full_query(self, port, rate):
        fmt = host.complete(self.short, rate)
        eq(len(fmt), 104, 'only a complete format may reach the playback gate')
        method = FIELD['CoupledReplay'](self.mm, self.crt, self.dos, fmt, port)
        hr, supported = method.run()
        eq((method.io,len(method.calls)), ([host.P],1), 'one live complete-format SET')
        eq(method.calls[0]['format_sha256'], digest(fmt), 'exact complete-format proposal bytes')
        return fmt, dict(hresult=hx(hr), supported=bool(supported), callback=method.calls[0])


class LivePort:
    def __init__(self, s, ref):
        self.session = s
        self.range = s.data_range
        self.events = []
        base = ref.img.base
        i = ref.identity
        wanted = tuple(base+int(i[k],16) for k in ('wave_rva','property_item_rva','handler_thumb_rva'))
        eq((s.descriptor,s.item,s.handler), wanted, 'live GetDescription, property item and Thumb handler vs linked PE')
        eq((self.range,len(self.range)), (ref.range,88), 'live pin 0 range matches this PE')
        eq(s.range_address, base+int(i['range_rva'],16), 'live range pointer, not just matching contents')
        eq(s.wave, s.machine.methods[s.machine.ports['Wave']], 'Wave from this StartDevice registration')
        self.identity = dict(wave_object=hex(s.wave), wave_descriptor=hex(s.descriptor),
                             property_item=hex(s.item), handler_thumb=hex(s.handler),
                             range_sha256=digest(self.range))

    def submit(self, instance, verb, data):
        pin, reserved = struct.unpack('<II',instance)
        eq((pin,reserved,verb), (0,0,2), 'normal Wave pin proposal')
        status, size, after = self.session.propose(instance, verb, data)
        eq((size,bytes(after)), (len(data),data), 'live callback preserves submitted format')
        self.events.append(dict(wave_object=self.identity['wave_object'], pin=pin, format_bytes=len(data),
                                format_sha256=digest(data), status=hx(status)))
        return status, size
