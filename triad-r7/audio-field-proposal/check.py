#!/usr/bin/python3
"""Replay only the field pair's registered callbacks. No OS media access, guest, or hardware."""
import argparse
import json
import struct
import sys

sys.dont_write_bytecode = True
import field as f

OLD = f.HERE.parent / 'audio-host-proposal'
sys.path.insert(0, str(OLD))
# The previous script selects new GET/SET behavior for its private pair. Use its
# original query inputs, stream suite and field-mode property tests, not its pair pins.
import importlib.util
spec = importlib.util.spec_from_file_location('old_discovery', OLD/'check.py')
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)
from compare import INSTANCES, JACK_DATA, expected, map_address
from formats import BASIC, GET, SET, binding, ks_format, suite as format_suite
from replay import DriverImage
from route_linked import TOPO

CANDIDATE = 'f2cdad6d897e9b78c3ba7151f429a148cadaba1fe3487a01587c1150e7a1fede'
CANDIDATE_MAP = '196d1ba4ea0d9c3fd0b00dc71ba07cea4aed812bd4c17f894c888e18d14acc58'
CANDIDATE_MAP_RECORDS = 'eecc9bb64365140980fb5bca88f2e051b2b26b2e217bae9fb1ae5e4f90136cdc'
OLD_MEASURED = '74a11f932d5c330805a729c39d3268daa29ed0f33e2a0642e5a7aab2fbc154ae'
OLD_HOST = '186ccf5c81e7b10ad688f354c369ac10a7255e5af1db11f44ed40106a0940615'
CHANGED = ['tag-0001-fill-00-pin-0', 'tag-0001-fill-a5-pin-0']


def requests(headers):
    for (tag, fill), data in headers.items():
        for pin in (0, 1):
            yield f'tag-{tag:04x}-fill-{fill:02x}-pin-{pin}', data, pin, 8, False
    pcm = headers[1,0]
    for name, offset in [('major',16), ('subtype',32), ('specifier',48)]:
        bad = bytearray(pcm)
        bad[offset+15] ^= 1
        yield 'wrong-'+name, bytes(bad), 0, 8, False
    for name, data, pin, size, null in [
        ('59-byte-input',pcm[:59],0,8,False), ('size-over-capacity',struct.pack('<I',65)+pcm[4:],0,8,False),
        ('undersize-declared',struct.pack('<I',63)+pcm[4:],0,8,False), ('extra-byte',pcm+b'\x00',0,8,False),
        ('null-value',pcm,0,8,True), ('no-instance',pcm,None,0,False), ('short-instance',pcm,0,3,False),
        ('absent-pin',pcm,2,8,False)]:
        yield name,data,pin,size,null
    for name, data in [('pcm48k',ks_format()), ('legacy48k',ks_format(legacy=True)), ('44100',ks_format(rate=44100)),
                       ('mono',ks_format(channels=1)), ('24-bit',ks_format(bits=24))]:
        yield name, data, 0, 8, False


def check_jacks(img, text):
    count = 0
    for prop, item, target in img.bindings_at(map_address(text, TOPO, img)):
        size = len(JACK_DATA[prop])
        for label, pin, length in INSTANCES:
            for verb,caps in [(BASIC,(0,3,4,39,40,44)), (GET,(0,size-1,size,size+4))]:
                for cap in caps:
                    got = img.call(item,target,pin,verb,cap,instance_size=length)
                    f.need(got == expected(prop,pin==1 and length>=4,verb,cap,frozen=True),
                           f'historical jack ID {prop}: {label} {verb} {cap}')
                    count += 1
    f.need(count==120,'incomplete historical jack matrix')
    return count


def run():
    manifest,hist,src,signed,linked = f.held()
    pair = json.loads((f.OUT/'pair.json').read_bytes())
    files = {label:((f.OUT/label/'MochaAud.sys').read_bytes(),(f.OUT/label/'MochaAud.map').read_bytes())
             for label in ('control','candidate')}
    c, cm = files['control']
    n, nm = files['candidate']
    f.need(f.proof(signed,linked,c,cm,manifest) == pair['control'], 'saved control proof')
    ni = f.pe_info(n)
    f.need(f.sha(n)==pair['candidate']['sha256']==CANDIDATE and f.sha(nm)==pair['candidate']['map_sha256']
           and f.sha(f.map_records(nm))==CANDIDATE_MAP_RECORDS
           and ni['sip']==pair['candidate']['sip_sha256']!=f.SIP and ni['cert']==(0,0) and
           ni['imports']==f.pe_info(c)['imports'], 'candidate link proof')
    f.need(pair['historical_sources']=={k:f.sha(v) for k,v in src.items()} and
           f.sha(f.proposed(src[f.FILTER]))==pair['candidate_filter_sha256'] and
           pair['changed_sources']==[f.FILTER] and pair['control_objects'].keys()==pair['candidate_objects'].keys() and
           [k for k,v in pair['control_objects'].items() if v!=pair['candidate_objects'][k]]==['filters.obj'],
           'pair input proof')
    fixture = json.loads(f.checked((OLD/'measured.json').read_bytes(),OLD_MEASURED,'original regression'))
    oracle = fixture['implementations']['signed']
    f.need(oracle['sys_sha256']==f.SIGNED,'wrong signed oracle')
    host = json.loads(f.checked((f.HERE.parent/'audio-host-decision/receipt.json').read_bytes(), OLD_HOST,'host oracle'))
    headers, rows = old.headers(), {}
    for label,(raw,mp) in files.items():
        img, text = DriverImage(raw), mp.decode('ascii').replace('\r\n', '\n')
        wave = map_address(text,old.WAVE,img)
        addr = map_address(text,old.PROP,img)
        cb = binding(img,wave,addr,BASIC|SET)  # no GET in either field-based image
        props = {}
        for case,data,pin,size,null in requests(headers):
            status,count,after = img.call(*cb,pin,SET,len(data),instance_size=size,initial=data,null_value=null)
            f.need(count==len(data) and after==data, label+' mutated '+case)
            props[case]=f'0x{status:08x}'
        want = oracle['proposals'].copy()
        if label=='candidate':
            want.update({k:'0xc00000bb' for k in CHANGED})
        f.need(props==want and len(want)==28, label+' field proposal matrix')
        nfmt = format_suite(img,cb,current=False)
        ns = old.streams(img,text,headers)
        f.need(nfmt==oracle['existing_format_checks']==102 and ns==oracle['stream_checks'], 'format/stream regression')
        filt = img.words(wave,12)
        pin0 = img.words(filt[4],16)
        rng, = img.words(pin0[9],1)
        size, = img.words(rng,1)
        off = img.checked_rva(rng,size)
        rdata = bytes(img.image[off:off+size])
        previous, = [r for r in host['cases'] if r['case']==('original' if label=='control' else 'candidate')]
        f.need(rdata == bytes.fromhex(host['linked_range_hex']) and f.sha(rdata)==host['host_range_sha256'] and
               size==88 and f.sha(headers[1,0])==previous['format_sha256']==host['header_sha256'] and
               props[CHANGED[0]]==previous['proposal_ntstatus'], 'held host replay input differs')
        rows[label]=dict(sys_sha256=f.sha(raw), map_sha256=f.sha(mp), wave_rva=hex(wave-img.base),
                         proposal_rva=hex(addr-img.base), access='BASICSUPPORT|SET', proposals=props,
                         field_format_checks=nfmt, field_jack_checks=check_jacks(img,text), stream_checks=ns,
                         linked_range_sha256=f.sha(rdata), query_sha256=f.sha(headers[1,0]),
                         previous_host_case_with_exact_inputs=previous['case'], previous_host_supported=previous['supported'])
    diff = sorted(k for k,v in rows['control']['proposals'].items() if rows['candidate']['proposals'][k]!=v)
    f.need(diff==CHANGED,'unexpected changed cases')
    return dict(kind='actual linked field-pair ARM Thumb callback and stream replay', implementations=rows,
                changed_proposals=diff, original_field_oracle_sha256=OLD_MEASURED,
                held_host_decision_receipt_sha256=OLD_HOST, host_decision_rerun=False,
                host_inputs_checked='exact 64-byte query, 88-byte linked range and NTSTATUS matched earlier 15035 replay',
                guest_used=False, hardware_tested=False, audio_played=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--record-new',action='store_true',help='create the new field report (never overwrites)')
    record=p.parse_args().record_new
    report=run()
    path=f.HERE/'measured.json'
    if record:
        with path.open('x') as file:
            json.dump(report,file,indent=2)
            file.write('\n')
    else:
        saved=json.loads(path.read_bytes())
        # A fresh link can print identical MSVC symbol rows in a different order. run() has
        # already checked the *actual* raw maps against their build receipt and every map record.
        for label, original_raw_hash in [('control', f.MAP), ('candidate', CANDIDATE_MAP)]:
            old_raw=saved['implementations'][label].pop('map_sha256')
            new_raw=report['implementations'][label].pop('map_sha256')
            f.need(old_raw in (new_raw,original_raw_hash), 'unrecognized saved map: '+label)
        f.need(report==saved, 'saved field results do not match fresh replay')
    print('Field pair: 2/28 SET cases changed; 102 field format and 120 field jack checks per SYS.')
    print('Per SYS: 10 NewStream and 8 SetFormat calls plus pin admission; no OS load, hardware or playback.')


if __name__=='__main__':
    main()
