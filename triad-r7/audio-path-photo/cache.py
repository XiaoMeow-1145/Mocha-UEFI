#!/usr/bin/python3
"""Exercise the 15035 host cache with the photographed COM part ID, not the KS pin index."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import sys
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
LOOP = HERE.parent/'audio-builder-tag-loop'
sys.path.insert(0, str(LOOP))
loop = runpy.run_path(str(LOOP/'check.py'))
import tag_routes
from evidence import R0, R1, eq, hx, put, words
from helper_replay import DENIED, EMPTY, SCENARIOS, WAVE_ID

OBS = HERE.parent/'2026-12-04-passive-audio-host-path.json'
OBS_SHA = '2d90cc10f1faad6beaa8045fb919480d0e1a68ab882df0167a5d024c627bd8b5'
NOT_FOUND = '0x80070490'
NAMES = ('Topology1','Topology0','Wave1','Wave.DAC','Wave0')  # Names in the two-filter fixture.


def public_path(parts, public_id):
    base = tag_routes._TagPath

    class PhotoPath(base):
        def __init__(self, *args):
            super().__init__(*args)
            for name, p in parts.items():
                if p['kind'] != 0:
                    continue
                values = [p['flow'], p['connector']]
                self.pinvals[name] = values
                # Native public getters read their captured device-topology fields here.
                put(self.cpu,self.obj[name,'conn']+0x88,*values)
                eq(words(self.cpu,self.obj[name,'conn']+0x88,2),tuple(values),'public connector data')

        def callback(self, op):
            if op != ('part','local-id'):
                return super().callback(op)
            u = self.cpu
            eq(self.key[u.reg_read(R0)],('Wave0','part'),'GetLocalId on actual selected host')
            put(u,u.reg_read(R1),public_id)
            u.reg_write(R0,0)

    return PhotoPath


def case(image, cache, local, parts, driver, libs, hdr, dos):
    raw, link = driver
    reference = loop['FIELD']['Miniport'](raw,link)
    fields = loop['linked_fields'](image,reference)
    eq(fields['Wave']['pins'][0]['id'],0,'KS pin index, not COM GetLocalId')
    b,mm,crt,_ = [libs[n] for n in loop['DLLS']]
    session = loop['TagSession'](image,raw,link)
    try:
        port = loop['LivePort'](session,reference)
        make = lambda fmt: tag_routes.TagRoute(mm,crt,dos,port,fields,fmt)
        with patch.object(tag_routes,'_TagPath',public_path(parts,local)):
            row = loop['TagLoop'](b,crt,make,hdr,cache).run_loop()
        eq((session.counters(),session.stream,session.played),(loop['ZERO'],0,False),'no playback')
        eq([p['pin'] for p in port.events],[0,0,0],'all real miniport submissions still use KS pin zero')
        eq([p['wave_object'] for p in port.events],[port.identity['wave_object']]*3,'single initialized Wave')
    finally:
        session.close()
    eq(session.closed,True,'all port resources released')
    first,*later = row['attempts']
    eq([(x['helper_hresult'],x['store_calls'],x['part_calls']) for x in later],[(NOT_FOUND,[],[])]*2,'two non-PCM failures')
    calls = first['part_calls']; operations = first['store_calls']
    selected = row['retained_part'] is not None
    if image == 'candidate':
        eq(calls,[['GetPart',0,'Wave0'],['GetLocalId','Wave0',local],['GetTopologyObject','Wave0','Wave'],
                  ['GetDeviceId','Wave',WAVE_ID]],'actual part forwarding')
        eq(first['route']['format_bool'],1,'candidate accepts short query before cache access')
    else:
        eq((calls,operations,first['route']['format_bool']),([],[],0),'field signed/control reject PCM before using the cache')
    return dict(image=image,public_part_id=local,cache=cache,ks_proposal_pins=[v['pin'] for v in port.events],
                cache_before=row['store_before'],cache_after=row['store_after'],pcm_hresult=first['helper_hresult'],
                pcm_part_calls=calls,pcm_store_ops=operations,retained_host=row['retained_part'],successor=row['successor'],
                outer_cleanup_hresult=row['cleanup_hresult'],no_playback=True)


def measure():
    raw = OBS.read_bytes()
    eq(hashlib.sha256(raw).hexdigest(),OBS_SHA,'physical transcription')
    obs = json.loads(raw)
    eq(obs['path_result'],'FORMAT_PAIR_SAMPLED','public query completed')
    parts = dict(zip(NAMES,obs['upstream_parts'],strict=True))
    local = int(parts['Wave0']['local'],16)
    eq((local,parts['Wave0']['kind'],parts['Wave0']['connector'],parts['Wave0']['flow']),
       (0x10000,0,3,0),'photographed software input and public local ID')
    images = {k:(v,mp) for k,v,mp in loop['images']()}
    libs,readback = loop['packaged'](images['signed'][0])
    hdr = loop['builder_header'](libs['AudioEndpointBuilder.dll']); dos=loop['translate'](libs['ntdll.dll'])
    lv,dev = ('VT_UI4',local),('VT_LPWSTR',WAVE_ID)
    extra = {'local-matches-readonly':(lv,EMPTY,True),'both-match-readonly':(lv,dev,True)}
    # Expected store operations are checked after the unmodified caller executes. Never provide a routing outcome.
    cases = [('signed',local,'empty',False,[],(EMPTY,EMPTY)),('control',local,'empty',False,[],(EMPTY,EMPTY)),
             ('candidate',local,'empty',True,['gl','sl','gd','sd'],(lv,dev)),
             ('candidate',local,'empty-readonly',False,['gl','sl'],(EMPTY,EMPTY)),
             ('candidate',0,'empty',True,['gl','gd','sd'],(EMPTY,dev)),
             ('candidate',0,'empty-readonly',True,['gl','gd','sd'],(EMPTY,EMPTY)),
             ('candidate',local,'local-matches-readonly',True,['gl','gd','sd'],(lv,EMPTY)),
             ('candidate',local,'both-match-readonly',True,['gl','gd'],(lv,dev))]
    rows=[]
    with patch.dict(SCENARIOS,extra):
        for image,pid,cache,success,expected,after in cases:
            row = case(image,cache,pid,parts,images[image],libs,hdr,dos)
            eq((row['cache_after']['local'],row['cache_after']['device']),after,'computed typed cache pair')
            eq((row['retained_host'],row['outer_cleanup_hresult']),
               ({'tag':1,'name':'Wave0'},None) if success else (None,NOT_FOUND),'survives both later failures')
            eq(row['pcm_hresult'],hx(0) if success else hx(DENIED) if image=='candidate' else NOT_FOUND,'PCM helper return')
            eq([op['call'][0]+op['key'][0] for op in row['pcm_store_ops']],expected,'required versus optional writes')
            for op in row['pcm_store_ops']:
                denied = op['call']=='set' and cache.endswith('readonly')
                eq(op['hresult'],hx(DENIED if denied else 0),'modeled store response')
                if op['call']=='set' and op['key']=='local':
                    eq((op['site'],op['vt'],op['value']),('0x19dc2','VT_UI4',pid),'unmasked COM part ID write')
            rows.append(row)
    return dict(kind='CPU-executed 15035 audio endpoint-builder comparison',source_observation_sha256=OBS_SHA,
                packed_image=readback['audio-host-path-2'],field_public_part_id=local,control_public_part_id=0,
                ks_pin_index=0,format_proposals=len(rows)*3,cases=rows,
                limits='Only the public graph descriptions and part ID come from this photo. The property store/rights and opaque device ID are fixture inputs. No store access, permission failure, IPart selection by Builder, endpoint state transition, or sound was captured in the photo.')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group(required=True);mode.add_argument('--record-new',action='store_true');mode.add_argument('--verify',action='store_true')
    args=parser.parse_args(); payload=json.dumps(measure(),indent=2)+'\n'; dest=HERE/'cache-receipt.json'
    if args.record_new:
        with dest.open('x') as f: f.write(payload)
    else: eq(payload,dest.read_text(),'saved field-ID results')
    print('PASS: 8 native three-format loops; photographed 0x10000 and zero-control require different property writes; 24 KS pin-0 submissions, no audio stream.')


if __name__=='__main__':
    main()
