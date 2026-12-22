#!/usr/bin/python3 -B
"""Replay the stock 15035 three-tag route/cache decision on each guarded private link.

From the project root: /usr/bin/python3 -B triad-r7/audio-release-intake/guard_route.py --verify
Default: JSON to stdout. --record exclusively creates guard-route.json. No guest, driver load or stream.
"""
import argparse
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).absolute().parent
TRIAD = HERE.parent
sys.path[:0] = [str(HERE), str(TRIAD/'audio-builder-tag-loop'), str(TRIAD/'audio-path-decision'),
                str(TRIAD/'audio-builder-host-cache')]
import guard
from guard import base

PHOTO = 'triad-r7/2026-12-04-passive-audio-host-path.json'
PHOTO_PIN = '2d90cc10f1faad6beaa8045fb919480d0e1a68ab882df0167a5d024c627bd8b5'
WIM_PIN = '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178'
READER_PIN = '89a80fe9be984b48056f273d97ab675ba4cd3df4246edc697836cfa0414e2f36'
PINS = {
    'triad-r7/audio-release-intake/guard.py': '4fa688b3d592087242e33123653a4eac1f1bb3425686acc29ffd1f38d06bb9d8',
    'triad-r7/audio-path-decision/evidence.py': 'ed0c262be048c2d9fac3096696e243b650bdda9d4258b3a56c335109aa135c4d',
    'triad-r7/audio-path-decision/path_replay.py': 'd59135a16f62cf58f4c51382eb8843f89d0ce828925c95d006d70f4be86cadd4',
    'triad-r7/audio-builder-tag-loop/loop.py': 'f021b2dfd6d15967fc8f48e83d46de4678cafdbfcd26a10bcb2b0e7710f85715',
    'triad-r7/audio-builder-tag-loop/tag_routes.py': 'd6de968ce3e3ad2d9f8b5b3d38de346429dbc4a12fdc01afce840b1d47f212e5',
    'triad-r7/audio-builder-host-cache/helper_replay.py': '2d7ffbe00f05d6c642fa24551afb52b33cc195ed49e7feb1d2003a62dbba9edf',
    'triad-r7/audio-builder-host-cache/route_bridge.py': '07c876b723f892ec0a8827b36818f4de93ab37210d80a40d0c7ec89c6f2ad5db',
    **{k:v for k,v in guard.PINS.items() if k.startswith(('triad-r7/', 'windows-desktop/'))},
    base.CONTRACT+'registration.py':base.PINS[base.CONTRACT+'registration.py'],
}
NAMES = ('Topology1', 'Topology0', 'Wave1', 'Wave.DAC', 'Wave0')
NEW_STREAM = '?NewStream@Wave@@UAAJPAPAUIMiniportWaveRTStream@@PAUIPortWaveRTStream@@KEPATKSDATAFORMAT@@@Z'
CACHES = ('empty', 'empty-readonly', 'local-matches-readonly', 'both-match-readonly')


def checked_modules():
    for name, pin in PINS.items():
        base.stream_hash(name, pin)
    import evidence as ev
    import helper_replay as stores
    import registration as reg
    import tag_routes
    from inputs import PIN
    from loop import TagLoop
    from path_replay import SELECTED
    return SimpleNamespace(ev=ev, stores=stores, reg=reg, routes=tag_routes, loop=TagLoop,
                           field=SimpleNamespace(**ev.FIELD), selected=SELECTED, pin_guid=PIN)


def photo_path(m, parts, local):
    """Supply photographed public connector getters and the selected part's public GetLocalId."""
    class ObservedPath(m.routes._TagPath):
        def __init__(self, *args):
            super().__init__(*args)
            for name, p in parts.items():
                if p['kind'] == 0:
                    val = [p['flow'], p['connector']]
                    self.pinvals[name] = val
                    ptr = self.obj[name, 'conn'] + 0x88
                    m.ev.put(self.cpu, ptr, *val)
                    m.ev.eq(m.ev.words(self.cpu, ptr, 2), tuple(val), 'photo connector flow/type')

        def callback(self, op):
            if op != ('part', 'local-id'):
                return super().callback(op)
            u = self.cpu
            m.ev.eq(self.key[u.reg_read(m.ev.R0)], ('Wave0', 'part'), 'part whose public ID is requested')
            m.ev.put(u, u.reg_read(m.ev.R1), local)
            u.reg_write(m.ev.R0, 0)
    return ObservedPath


class StartedWave:
    """One actual registered Wave object on one driver CPU; model PortCls dispatch only."""
    def __init__(self, m, ref, linkmap):
        from unicorn import UC_HOOK_CODE
        self.m, self.posts, self.entered, self.new_stream = m, [], [], 0
        text = linkmap.decode('ascii').replace('\r\n', '\n')
        self.r = r = m.reg.Run(ref.img, text, 'ok')
        d = ref.img
        eq = m.ev.eq
        # Resolve even the inline-emitted NewStream from this exact map and concrete vtable.
        rows = [s.split() for s in text.splitlines() if NEW_STREAM in s]
        va, = [int(s[2], 16) for s in rows if s[1] == NEW_STREAM and s[-1] == 'stream.obj']
        eq(r.r(r.vtables['Wave'] + 6*4), va|1, 'NewStream vtable slot versus own map')
        d.checked_rva(va, 2, executable=True)
        def stream_hit(u, addr, size, unused):
            self.new_stream += 1
        def callback_hit(u, addr, size, unused):
            ptr = u.reg_read(m.reg.REG[0])
            self.entered.append(tuple(struct.unpack('<9I', u.mem_read(ptr,36))))
        r.u.hook_add(UC_HOOK_CODE, stream_hit, begin=va, end=va)
        r.u.hook_add(UC_HOOK_CODE, callback_hit, begin=ref.cb[1]&~1, end=ref.cb[1]&~1)
        r.check()
        self.wave = r.ports['Wave']['mini']
        eq((r.ports['Wave']['registered'], r.r(self.wave), r.links),
           (True, r.vtables['Wave'], [('Wave',1,'Topology',0)]), 'registered Wave and physical connection request')
        out = m.reg.TMP + 0x80
        r.w(out, 0xdeadbeef)
        eq(r.method(self.wave, 3, out), 0, 'live Wave::GetDescription')
        desc = r.r(out)
        eq((desc, desc-d.base), (r.filters['Wave'], int(ref.identity['wave_rva'],16)), 'exact Wave descriptor')
        auto, pins = r.r(desc+4), r.r(desc+16)
        self.item = item = r.r(auto+8)
        self.handler = handler = r.r(item+12)
        eq((r.r(auto),r.r(auto+4),item,handler,bytes(r.u.mem_read(r.r(item),16)),r.r(item+4),r.r(item+8)),
           (16,1,*ref.cb,m.pin_guid,14,0x203), 'registered pin property, flags and Thumb entry')
        rng = r.r(r.r(pins+9*4))
        self.range = bytes(r.u.mem_read(rng,r.r(rng)))
        eq((r.r(pins+8*4), len(self.range), self.range, rng-d.base),
           (1,88,ref.range,int(ref.identity['range_rva'],16)), 'same live pin-0 range used for host replies')
        eq((self.entered,self.new_stream),([],0),'no registration-time proposal or stream')
        self.identity = dict(wave_object=hex(self.wave),wave_vtable_rva=hex(r.vtables['Wave']-d.base),
                             registered=r.registrations.copy(),get_description=r.descriptions.copy(),
                             physical_connection=r.links.copy(),new_stream_thumb_rva=hex((va|1)-d.base),
                             property_item_rva=hex(item-d.base),handler_thumb_rva=hex(handler-d.base),
                             live_flags=hex(r.r(item+8)),range_rva=hex(rng-d.base),range_sha256=base.digest(self.range))

    def submit(self, instance, verb, data):
        m, r = self.m, self.r
        eq = m.ev.eq
        eq((instance,verb,len(data),r.ports['Wave']['mini'],r.ports['Wave']['registered']),
           (bytes(8),2,64,self.wave,True), 'native KSP_PIN 0 SET to started Wave')
        req, inst, buf = (m.reg.DATA+i for i in (0x5000,0x5100,0x5200))
        args = (self.wave,0,0xffffffff,self.item,verb,len(instance),inst,len(data),buf)
        framed = [(req,struct.pack('<9I',*args)),(inst,instance),(buf,data)]
        for p,v in framed:
            r.u.mem_write(p-4,b'LEFT'+v+b'RGHT')
        before = len(self.entered)
        status = r.call(self.handler,req)
        eq(self.entered[before:],[args],'observed actual handler entry with registered Wave MajorTarget and item')
        for p,v in framed:
            eq(bytes(r.u.mem_read(p-4,len(v)+8)),b'LEFT'+v+b'RGHT','unmodified request/instance/value/guards')
        size = r.r(req+28)
        self.posts.append(dict(wave_major_target=hex(self.entered[-1][0]),pin=struct.unpack_from('<I',instance)[0],
                               value_size_after=size,format_sha256=base.digest(data),ntstatus=m.ev.hx(status)))
        return status,size

    def close(self):
        # Drop the modeled PortCls owners. This is observer cleanup, not a Windows PnP remove test.
        r,m = self.r,self.m
        for name in ('Wave','Topology'):
            p = r.ports[name]
            m.ev.eq(r.owned.pop(name),p['p'],'release matching registered port owner')
            p['registered'] = False
            m.ev.eq(r.release(p),0,'release concrete miniport')
        ext_slot = m.reg.EXT+0x100
        m.ev.eq(r.r(ext_slot),r.adapter,'device extension retained the original adapter')
        r.w(ext_slot,0)
        r.api('PcUnregisterAdapterPowerManagement',m.reg.FDO,0,0,0,0,0)
        m.ev.eq(r.method(r.adapter,2),0,'release the separate device extension owner')
        m.ev.eq((r.power,r.opened,r.closes,r.allocs,self.new_stream),(0,1,1,{},0),
                'release model owners, close modeled board, no Wave::NewStream entry')


def case(m, label, ref, mp, fields, parts, local, libs, graph, cache):
    mm,crt,builder,normal,dos = libs
    s = m.stores
    eq,hx = m.ev.eq,m.ev.hx
    port = StartedWave(m,ref,mp)
    make = lambda fmt: m.routes.TagRoute(mm,crt,dos,port,fields,fmt,graph)
    with patch.object(m.routes,'_TagPath',photo_path(m,parts,local)):
        row = m.loop(builder,crt,make,normal,cache).run_loop()
    port.close()
    # Expectations are checked only after the native caller has chosen its successor.
    connected = graph == 'connected'
    ok_pcm = connected and label == 'candidate'
    keep = ok_pcm and cache != 'empty-readonly'
    expected_part = dict(tag=1,name='Wave0') if keep else None
    eq((row['retained_part'],row['successor'],row['cleanup_hresult'],row['route_refs_balanced']),
       (expected_part,'next_optional_search' if keep else 'error_cleanup',None if keep else hx(m.ev.NOT_FOUND),True),
       'outer caller retained-part and successor after three iterations')
    ops_by_cache = {'empty':['gl','sl','gd','sd'],'empty-readonly':['gl','sl'],
                    'local-matches-readonly':['gl','gd','sd'],'both-match-readonly':['gl','gd']}
    local_value, dev_value = ('VT_UI4',local), ('VT_LPWSTR',s.WAVE_ID)
    corrected = dict(local=local_value,device=dev_value)
    eq(row['store_after'], corrected if ok_pcm and cache=='empty' else row['store_before'],'typed store after loop')
    proof = []
    eq(len(port.posts),3 if connected else 0,'native callbacks per case')
    for i,attempt in enumerate(row['attempts']):
        tag,route = attempt['tag'],attempt['route']
        primary = ok_pcm and tag==1
        callback = route['field_callback']
        post = port.posts[i] if connected else None
        if post:
            eq((post['pin'],post['wave_major_target'],post['format_sha256'],post['ntstatus'],post['value_size_after']),
               (0,port.identity['wave_object'],attempt['format_sha256'],hx(0xc00000bb if primary else 0xc0000272),64),
               'matched actual Builder bytes, registered object and callback result')
            eq(callback,dict(instance_hex='00'*8,format_sha256=post['format_sha256'],
                             value_size_after=64,ntstatus=post['ntstatus']),'native I/O bridge and driver agree')
        else:
            eq(callback,None,'no bridge peer never dispatches a property')
        expected_io = [m.ev.host.P,m.ev.host.RSIZE,m.ev.host.RDATA] if primary else [m.ev.host.P] if connected else []
        eq((route['format_and_range_io'],route['proposal_hresult'],route['format_hresult'],route['format_bool'],
            route['range_memcmp_calls'], route['declared_range_matches']),
           (expected_io,hx(0x80070032 if primary else 0x80070491) if connected else None,hx(0) if connected else None,
            int(primary) if connected else None,3 if primary else 0,[[0,1]] if primary else []),'stock format/range decision')
        eq((route['hresult'],route['parts']), (hx(0) if primary else hx(m.ev.NOT_FOUND),m.selected if primary else []),
           'actual private route and returned list')
        ops, calls = attempt['store_calls'],attempt['part_calls']
        eq([op['call'][0]+op['key'][0] for op in ops],ops_by_cache[cache] if primary else [],'required vs optional cache writes')
        eq(calls,[['GetPart',0,'Wave0'],['GetLocalId','Wave0',local],['GetTopologyObject','Wave0','Wave'],
                  ['GetDeviceId','Wave',s.WAVE_ID]] if primary else [],'forwarded selected public part')
        for op in ops:
            eq(op['hresult'],hx(s.DENIED if op['call']=='set' and cache.endswith('readonly') else 0),'modeled store response')
            if op['call']=='set' and op['key']=='local':
                eq((op['site'],op['vt'],op['value']),('0x19dc2','VT_UI4',local),'required write of entire public local ID')
        hr = 0 if primary and keep else s.DENIED if primary else m.ev.NOT_FOUND
        eq((attempt['helper_hresult'],attempt['returned'],attempt['held_after'],attempt['any_success_after']),
           (hx(hr),expected_part if primary else None,expected_part,int(keep)),'helper vs outer retained part')
        proof.append(dict(tag=hex(tag),format_bytes=64,format_sha256=attempt['format_sha256'],
                          observed_callback=post,proposal_hresult=route['proposal_hresult'],
                          io=route['format_and_range_io'],range_comparisons=route['range_memcmp_calls'],
                          range_match_results=route['declared_range_matches'],format_hresult=route['format_hresult'],
                          supported=None if route['format_bool'] is None else bool(route['format_bool']),
                          route_hresult=route['hresult'],route_parts=route['parts'],part_calls=calls,store_calls=ops,
                          helper_hresult=attempt['helper_hresult'],returned=attempt['returned'],held_after=attempt['held_after']))
    return dict(image=label,graph=graph,cache=cache,registration=port.identity,store_before=row['store_before'],
                store_after=row['store_after'],attempts=proof,retained_after_three_tags=row['retained_part'],
                caller_successor=row['successor'],successor_rva=row['successor_rva'],outer_cleanup_hresult=row['cleanup_hresult'],
                new_stream_method_entries=port.new_stream,route_refs_balanced=row['route_refs_balanced'],
                remaining_driver_pool_allocations=len(port.r.allocs))


def measure():
    if not __debug__:
        raise RuntimeError('replay assertions require Python without -O')
    m = checked_modules()
    obs = json.loads(base.read(PHOTO,PHOTO_PIN))
    parts = dict(zip(NAMES,obs['upstream_parts'],strict=True))
    local = int(parts['Wave0']['local'],16)
    m.ev.eq((obs['path_result'],parts['Wave0']['kind'],parts['Wave0']['connector'],parts['Wave0']['flow'],local),
            ('FORMAT_PAIR_SAMPLED',0,3,0,65536),'photographed host connector and public ID')
    base.stream_hash(base.WIM,WIM_PIN)
    base.stream_hash(base.WIMTOOL,READER_PIN)
    mm,crt,builder,ntdll = (m.ev.dll(n) for n in guard.HOST_NAMES)
    libs = (mm,crt,builder,m.ev.builder_header(builder),m.ev.translate(ntdll))
    lv,dev = ('VT_UI4',local),('VT_LPWSTR',m.stores.WAVE_ID)
    extra = {'local-matches-readonly':(lv,m.stores.EMPTY,True),'both-match-readonly':(lv,dev,True)}
    images,rows = {},[]
    with patch.dict(m.stores.SCENARIOS,extra):
        for side in ('control','candidate'):
            sys_pin,map_pin = guard.PAIRS['guarded-'+side]
            folder = guard.GUARDED+'/'+side+'/'
            sy,mp = folder+'unsigned/MochaAud.sys',folder+'MochaAud.map'
            raw,link = base.read(sy,sys_pin),base.read(mp,map_pin)
            ref = guard.port_for(m.field,raw,link,False)
            with patch.object(m.field.field,'OUT',base.ROOT/guard.GUARDED):
                fields = m.ev.linked_fields(side,SimpleNamespace(img=ref.img,identity={'map_sha256':map_pin}))
            m.ev.eq(fields['Wave']['pins'][0]['id'],0,'linked KS pin index, distinct from public COM local ID')
            images[side] = dict(sys=sy,sys_bytes=len(raw),sys_sha256=sys_pin,map=mp,map_bytes=len(link),map_sha256=map_pin,
                                binding=ref.identity,linked_filter_graph=fields)
            for graph,cache in [('connected',c) for c in CACHES]+[('no-bridge-peer','empty')]:
                rows.append(case(m,side,ref,link,fields,parts,local,libs,graph,cache))
    a = [x for row in rows for x in row['attempts']]
    ops = [op for x in a for op in x['store_calls']]
    counts = dict(fresh_started_driver_cases=len(rows),three_tag_caller_runs=len(rows),native_tag_attempts=len(a),
                  same_instance_callbacks=sum(x['observed_callback'] is not None for x in a),
                  not_reached_no_peer=sum(x['observed_callback'] is None for x in a),
                  short_pcm_range_fallbacks=sum(bool(x['range_match_results']) for x in a),
                  retained_wave_after_all_tags=sum(row['retained_after_three_tags'] is not None for row in rows),
                  cache_operations=len(ops),cache_set_attempts=sum(op['call']=='set' for op in ops),
                  denied_cache_sets=sum(op['call']=='set' and op['hresult']==m.ev.hx(m.stores.DENIED) for op in ops),
                  new_stream_method_entries=sum(row['new_stream_method_entries'] for row in rows))
    m.ev.eq(tuple(counts.values()),(10,10,30,24,6,4,3,11,4,2,0),'complete guarded comparison matrix')
    return dict(kind='guarded unsigned ARMNT links with stock build 15035 three-tag host selection',counts=counts,
                host=dict(wim=base.WIM,wim_sha256=WIM_PIN,index=1,reader=base.WIMTOOL,reader_sha256=READER_PIN,
                          system32={n:m.field.SHA[n] for n in guard.HOST_NAMES},tag_order=['0x1','0x92','0x164'],
                          start_rva='0x1b800',optional_search_entry_rva='0x1e9d8',cleanup_entry_rva='0x1cbba'),
                public_input=dict(transcription=PHOTO,transcription_sha256=PHOTO_PIN,photo_sha256_from_transcription=obs['photo']['sha256'],
                                  public_parts=parts,wave0_get_local_id=local,ksp_pin_pinid=0),
                limits=['One fresh modeled registration per case; all reached callbacks use that case\'s actual initialized Wave MajorTarget, descriptor, registered handler and own linked pin range. Repeated pointer numbers across cases are not a shared object.',
                        'ARM driver AddDevice/StartDevice, miniport methods, Builder caller/helper, MMDevAPI walker/format/range matcher and selected CRT routines execute. Kernel/PortCls, I/O framing, graph peers, opaque device ID, COM bridges and property-store rights are bounded models.',
                        'The photo supplies public part fields and the 65536 local ID. It did not observe these private Builder decisions, calls, cache rights or cache contents.',
                        'The next optional search entry is a stop boundary. No downstream selection, ACTIVE endpoint, physical board safety, audible output or release eligibility is inferred. No guest/device, playback, package or signing operation.'],
                images=images,cases=rows,replay_source_sha256=PINS)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    mode = p.add_mutually_exclusive_group()
    mode.add_argument('--record',action='store_true')
    mode.add_argument('--verify',action='store_true')
    args = p.parse_args()
    report = measure()
    text = json.dumps(report,indent=2,ensure_ascii=False)+'\n'
    out = HERE/'guard-route.json'
    if args.record:
        with out.open('x',encoding='utf-8') as f:
            f.write(text)
    elif args.verify:
        if out.read_text(encoding='utf-8') != text:
            raise ValueError('guard-route.json differs from fresh run')
    else:
        print(text,end='')
    if args.record or args.verify:
        print(json.dumps(report['counts'],separators=(',',':')))


if __name__ == '__main__':
    main()
