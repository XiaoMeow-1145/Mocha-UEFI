#!/usr/bin/python3
"""Reproduce the audio CAR ownership evidence without a board, image edit or driver installation."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
import replay
import resources
import shipped
import source
import wdk

HERE = Path(__file__).resolve().parent
PREV = HERE.parent/'gpu-i2c5-handoff/receipt.json'
PREV_SHA = '7ff7e276c59a642156a3548996de1aa1dd51c68cd2fe55c7032429f87dbea49d'
H_WORDS = {0x008,0x014,0x30c,0x328}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def compact(x):
    return json.dumps(x,sort_keys=True,separators=(',',':')).encode('ascii')


def join(prev,src,binary,layout,adapter,objects):
    board=prev['binding']['field_board']; fw=layout['firmware']; disk=binary['source']
    need(board['image_sha256']==disk['image_sha256']!=fw['image_sha256'] and disk['wim_sha256']!=fw['wim_sha256'] and
         disk['member_sha256']==layout['programs']['menu9_WIM']['sys_sha256'] and disk['member_bytes']==33264,
         'two distinct RAM images must independently identify the same audio module')
    need(prev['schema']=='mocha-i2c5-handoff/1' and not any(prev['scope'].values()) and
         not prev['binding']['usable_board_specific_host_pmic_chain_identified'],'prior resource boundary')
    need(fw['photo_endpoint']=='not-present' and fw['photo_problem_before_after']==[0,0], 'field observation changed')
    def pairs(entries): return [(int(a,16),int(b,16)) for a,b in entries]
    aml=pairs(fw['AUD0']['fixed_rw_base_length']); base,size=aml[0]
    mem=src['pins_and_resources']['memory']
    need(aml==pairs(board['field_namespace']['AUD0']['fixed_rw_base_length'])==pairs(objects['mapper']['raw_base_lengths'])==
         [(mem[k]['raw_base'],mem[k]['min_bytes']) for k in fw['ordered_slots']] and (base,size)==(0x60006000,0x500) and
         len(aml)==13 and fw['AUD0']['level_high_exclusive_gsi']==board['field_namespace']['AUD0']['level_high_exclusive_gsi']==[136],
         'board, object or source resource declaration differs')
    need(binary['car_base']['raw']==hex(base) and binary['car_base']['field_length']==hex(size) and
         layout['cases_per_program']==46 and layout['field_and_current_case_results_equal'] and
         layout['replay_cases']['split_adjacent_no_hole']['ntstatus']=='0xc0000182' and
         layout['replay_cases']['both_560']['car_bytes']==0x560,'resource parser contract')
    all_offsets=set(src['collisions']['audio_offsets'])
    observed={int(v['offset'],16) for v in binary['sites'].values() if v['field_reached']}
    need(len(src['car_sites'])==src['native']['traced_car_sites']==44 and len(all_offsets)==24 and
         all_offsets=={int(v['offset'],16) for v in binary['sites'].values()} and all_offsets-observed=={0x55c} and
         (binary['counts']['field_sites'],len(observed))==(57,23), 'source vs shipped CAR inventory')
    spec={r['offset']:r for r in src['collisions']['i2c5']}; regs=board['shared_CAR']
    need(len(spec)==7 and {r['offset'] for r in spec.values() if r['same_word']}==H_WORDS and
         src['oem_clocks']['apbdma']['id']==34 and src['oem_clocks']['i2c5']['id']==regs['clock_reset_id']==47,
         'audio and I2C5 identities')
    rows=[]
    for name,x in sorted(binary['r59_words'].items(),key=lambda v:int(v[1]['offset'],16)):
        off=int(x['offset'],16); specrow=spec[off]; hit=off in H_WORDS
        need(int(regs['all_seven_four_byte_words_inside_AUD0'][name],16)==int(x['physical'],16)==specrow['physical']==base+off and
             off+4<=size and (x['access']!='not seen')==hit and not specrow['same_bits'] and
             specrow['audio_target_mask']==(4 if hit else 0) and x['audio_mask']==('0x4' if hit else None), 'shared word '+name)
        if hit:
            need(x['access']==('read' if off in (8,0x14) else 'write') and
                 int(x['i2c5_bit_mask'],16)==specrow['reference_mask']==0x8000 and
                 all(binary['sites'][pc]['width']==4 for pc in x['rvas']), 'shared word access width or bit '+name)
        rows.append(dict(name=name,physical=x['physical'],offset=hex(off),audio=x['access'],audio_mask=x['audio_mask'],
                         i2c5_mask=hex(specrow['reference_mask']),rvas=x['rvas']))
    h=binary['h_bank']; need((h['cases'],h['sampled_dma'],h['busy'],h['accepted'])==(32,8,4,28),'H predicate controls')
    for p,value in adapter['source_pins'].items():
        need(objects['original_sha256'][p]==value==src['inputs'][p]['sha256'],'candidate baseline '+p)
    for name,value in adapter['generated_full_source_sha256'].items():
        need(objects['candidate_sha256']['audio-speaker/'+name]==value,'behavioural and WDK projections differ: '+name)
    c=adapter['counts']; ly=objects['layout']
    need(adapter['host_matches_arm'] and (c['cases'],c['paired'],c['denied'],c['pins'],c['releases'])==(464,278,186,308,308) and
         (objects['counts']['armnt_objects'],objects['counts']['rewritten_external_calls'],objects['actual_kit_headers'])==(7,5,40) and
         (ly['original_size'],ly['candidate_size'],ly['route_offset'])==(360,376,356) and
         objects['mapper']['identical_code_and_relocations'],'candidate behavioural or object boundary')
    return dict(shared_words=rows, distinct_images_same_module=True, field_offsets=len(observed), source_offsets=len(all_offsets),
                mapping_extent_bytes=size, h_bank_mask_not_overlapping=True,
                nontargeted_bits_not_a_separate_grant=True,
                denial_scope='The two projected SoC routines refuse before their body. Full cold RUN calls MochaBusEnter first; I2C1 and pinmux effects can precede this refusal.')


def measured(work):
    prior=PREV.read_bytes(); need(digest(prior)==PREV_SHA,'prior record differs'); prev=json.loads(prior)
    src=source.measure(work); binary=shipped.measure(work); layout=resources.measure(work)
    adapter=replay.measure(work); objects=wdk.measure(work)
    result=join(prev,src,binary,layout,adapter,objects)
    native=src['native']; cases=native['cases']; need(len(cases)==45 and native['clock_m_truth_table']['cases']==512,'native controls')
    # The original verbose event vectors can be regenerated from source.py. Keep
    # each ordered trace hash, result and the H-bank operations instead of huge logs.
    brief={name:{'events':len(c['events']),'ordered_sha256':digest(compact(c['events'])),'result':c['result'],
                 'h_word_operations':[[hex(e[4]),e[5],hex(e[6])] for e in c['events'] if e[3]==0 and e[4] in H_WORDS]}
           for name,c in cases.items()}
    source_summary={**src,'native':{**native,'cases':brief},'full_report_sha256':digest(compact(src))}
    need(not list(work.iterdir()),'unexpected retained scratch')
    return {'schema':'mocha-audio-car-ownership/1','prior_receipt_sha256':PREV_SHA,
            'study_sources_sha256':{f.name:digest(f.read_bytes()) for f in sorted(HERE.iterdir()) if f.suffix in ('.py','.c','.h')},
            'cross_checks':result,'original_source':source_summary,'shipped_armnt':binary,'resource_layout':layout,
            'candidate':adapter,'wdk_objects':objects,'scope':{k:False for k in ('device_accessed','windows_booted',
            'image_or_policy_changed','pnp_authority_observed','firmware_handoff_observed','pmic_read','cpu_scheduling_changed',
            'gk20a_pixels_measured','speaker_endpoint_activated','audible_stereo_measured')}}


def main():
    p=argparse.ArgumentParser(description=__doc__); group=p.add_mutually_exclusive_group()
    for mode in ('verify','record'): group.add_argument('--'+mode,action='store_true')
    args=p.parse_args()
    with TemporaryDirectory(prefix='mocha-audio-car-') as d: r=measured(Path(d))
    data=json.dumps(r,sort_keys=True,indent=2).encode('ascii')+bytes([10]); out=HERE/'receipt.json'
    if args.verify: need(out.read_bytes()==data,'retained audio ownership evidence differs')
    elif args.record:
        with out.open('xb') as f: f.write(data)
    else:
        sys.stdout.buffer.write(data); return
    print('PASS: 4/7 shared CAR words, audio 0x4 vs I2C5 0x8000; 46 parser cases per binary, '
          '7 WDK objects; {cases} host/ARMNT cases, {assertions} checks, {denied} denials. No hardware.'.format(**r['candidate']['counts']))
    print('receipt sha256:',digest(data))


if __name__=='__main__':
    main()
