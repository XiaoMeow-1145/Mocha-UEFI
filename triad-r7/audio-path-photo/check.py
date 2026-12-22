#!/usr/bin/python3
"""Replay the public path in the field photograph, without supplying its format answers to the reader."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import sys
import tempfile
from unittest.mock import patch

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent
OBS = TRIAD/'2026-12-04-passive-audio-host-path.json'
CPU0_PE = ROOT/'build/windows-triad-r7/ram-passive-audio-host-path-2/mocha-triad-passive-audio-host-path-2.img'
REPLAY = TRIAD/'audio-host-path-replay'
sys.path.insert(0, str(REPLAY))
replay = runpy.run_path(str(REPLAY/'check.py'))
import topology_fixture as top
from platform_fixture import executable, eq, digest
from field import named_audio_members, pe_info, ctl, INF, SIP, SIGNED, OUT
from inputs import Image, SHA

PHOTO = 'c25eee04e015ac60eeafce64b448e63ced7ce628de32553a001c97fb7f38f7f6'
PE = '79aba4c268166f93c5be8091edf71b562d126641827d1041c29a4df8a653e3ff'
WIM = '2d438ddbc45588db811ded12252c5c5f40806c37a7ed8ce62e6b422304388d48'
CANDIDATE = 'f2cdad6d897e9b78c3ba7151f429a148cadaba1fe3487a01587c1150e7a1fede'
PARTS = ('T1','T0','W1','DAC','W0')  # Fixture labels, not encoded by the field's local part IDs.
TOPOLOGY = {1:'Topology',2:'Wave'}


def file_sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def inputs(obs):
    media = runpy.run_path(str(ROOT/'windows-desktop/touch-pe/media.py'))
    eq((obs['image']['host_sha256'],file_sha(CPU0_PE)),(PE,PE),'host console-v2 artifact')
    with tempfile.TemporaryDirectory() as tmp:
        wim = Path(tmp)/'boot.wim'
        media['copy_wim'](media['fat_volume'](CPU0_PE,968704),wim)
        eq(file_sha(wim), WIM, 'menu 9 WIM')
        member = lambda name: media['wim_file'](wim,name)
        raw = {n:member('Windows/System32/'+n) for n in ('MMDevAPI.dll','ntdll.dll','msvcrt.dll')}
        for n,v in raw.items(): eq(digest(v),SHA[n],n+' identity')
        pkg = {n:member('MochaTriad/Drivers/Audio/'+n) for n in ('MochaAud.cat','MochaAud.inf','MochaAud.sys')}
        eq(member('MochaTriad/AUPATH.EXE'),(TRIAD/'audio-host-path/AUPATH.EXE').read_bytes(),'actual RAM reader bytes')
    signed = pkg['MochaAud.sys']; prop = (OUT/'candidate/MochaAud.sys').read_bytes()
    eq((digest(signed),digest(pkg['MochaAud.inf']),digest(prop)),(SIGNED,INF,CANDIDATE),'compared driver and INF identities')
    members = named_audio_members(pkg['MochaAud.cat'])
    a,b = pe_info(signed),pe_info(prop)
    eq(members,{'MochaAud.sys':SIP,'MochaAud.inf':INF},'named field catalog entries')
    eq((a['sip'],bool(a['cert'][1]),b['cert'],b['sip']==SIP),(SIP,True,(0,0),False),'catalog coverage')
    # Test the exact field candidate, not the earlier unfrozen proposal with another hash.
    signers = ctl.catalog_members(pkg['MochaAud.cat'], {n:pkg[n] for n in ('MochaAud.sys','MochaAud.inf')}, local_names=True)['signers']
    try:
        ctl.catalog_members(pkg['MochaAud.cat'],{'MochaAud.sys':prop,'MochaAud.inf':pkg['MochaAud.inf']},local_names=True)
    except ValueError as e:
        eq(str(e),'CAT does not cover final bytes: MochaAud.sys','specific catalog refusal')
        refusal = str(e)
    else:
        raise AssertionError('catalog unexpectedly covers candidate')
    catalog = dict(sha256=digest(pkg['MochaAud.cat']),field_sip=a['sip'],candidate_sip=b['sip'],
                   field_sys_sha256=digest(signed), candidate_sys_sha256=digest(prop),
                   signer_certificate_sha256=[s['certificate_sha256'] for s in signers], candidate_embedded_signature=False,
                   field_package_matches_catalog=True,candidate_matches_same_catalog=False,refusal=refusal,guest_trust_evaluated=False)
    return {n:Image(n,v) for n,v in raw.items()},catalog


def visible_parts(parts):
    expected = []
    for p in parts:
        expected.append('part={part} topology={topology} local={local} kind={kind} connector={connector} flow={flow} subtype={subtype}'.format(**p))
        if 'incoming' in p: expected.append('incoming='+str(p['incoming']))
    return expected


def measure(photo=None):
    obs = json.loads(OBS.read_bytes()); eq(obs['photo']['sha256'],PHOTO,'source image reference')
    if photo is not None: eq(file_sha(photo),PHOTO,'supplied operator image bytes')
    parts = obs['upstream_parts']; eq([p['part'] for p in parts],list(range(5)),'field part order')
    eq([p['topology'] for p in parts],[1,1,2,2,2],'two independently board-owned topology objects')
    graph = {name:(TOPOLOGY[p['topology']],int(p['local'],16),p['kind'],p['connector'] if p['kind']==0 else None,
                   p['flow'] if p['kind']==0 else None) for p,name in zip(parts,PARTS,strict=True)}
    answers = [(q['bytes'],q['hr'],q['supported']) for q in obs['format_answers']]
    eq(answers,[(64,'0x00000000',False),(104,'0x00000000',True)],'operator transcription')
    eq((obs['native_last_line'],obs['path_result'],obs['native_exit'],obs['launcher_footer']),
       ('AUPATH FORMAT_PAIR_SAMPLED rc=20','FORMAT_PAIR_SAMPLED',20,'[triad] native_exit=20'),'photo footers')
    eq(obs['target_before'],obs['target_after'],'board before and after in photo')
    eq((obs['target_before']['instance'],obs['target_before']['version'],obs['target_before']['cfgret'],obs['target_before']['problem']),
       (r'ACPI\MOCH0002\0','0.2.0.0',0,0),'photographed board identity')
    ep=obs['render_endpoint']; eq((ep['index'],ep['state'],ep['owner'],ep['basis'],ep['topology_verified_media']),
                                (0,'not-present','board','TOPOLOGY',obs['target_before']['instance']),'photographed endpoint')
    dlls,catalog = inputs(obs)
    mm,crt = dlls['MMDevAPI.dll'],dlls['msvcrt.dll']; field=replay['FIELD']
    dos=field['translate'](dlls['ntdll.dll']); ports=field['miniports'](); binary,meta=executable(); slots=top.slots()
    rows=[]
    for image,case in [('signed','connected'),('control','connected'),('candidate','connected'),('signed','no-bridge'),('signed','ambiguous')]:
        with patch.dict(top.GRAPH,graph,clear=True):
            row=replay['one'](image,case,20 if case=='connected' else 21,binary,meta,slots,replay['provider'](mm,crt,dos,ports[image]))
        lines=[line.strip() for line in row['stdout_lines']]
        if case=='connected':
            eq([s for s in lines if s.startswith(('part=','incoming='))],visible_parts(parts),'compared all five field descriptions and three incoming counts')
            eq((lines.count('target.instance='+ep['topology_verified_media']),lines.count('target.version='+obs['target_before']['version']),
                lines.count('EP index=0 state=not-present owner=board basis=TOPOLOGY'), lines.count('topology.verified_media='+ep['topology_verified_media']),
                lines.count('pnp_parent step=INSTANCE_TYPE VT=0x00000000'),lines.count('path_result='+obs['path_result']),lines[-1]),
               (2,2,1,1,1,1,obs['native_last_line']),'matched selected board, endpoint and completion fields')
        actual=[(q['size'],q['hresult'],q['supported']) for q in row['format_calls']]
        eq(actual, ([] if case!='connected' else [(64,'0x00000000',True),answers[1]] if image=='candidate' else answers),image+' '+case)
        rows.append(dict(image=image,case=case,rc=row['rc'],visited=row['visited_fixture_parts'],
                         format_calls=row['format_calls'],same_two_answers_as_photo=(actual==answers if case=='connected' else None),
                         path_result=next(s.split('=',1)[1] for s in lines if s.startswith('path_result='))))
    return dict(kind='photograph-constrained public topology reader replay',photo_sha256=PHOTO,
                observation_sha256=file_sha(OBS),artifact_sha256=PE,boot_wim_sha256=WIM,reader_sha256=meta['sha256'],
                scope='Local IDs and public connector descriptions come from the photo. Its BOOLs are used only in assertions after execution. Link graph/COM and kernel I/O are modeled; the two 15035 host decisions and driver callbacks run. Not a second physical test or a raw-log match.',
                catalog=catalog,cases=rows,endpoint_builder_executed=False,playback_performed=False)


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--photo',type=Path,help='optional read-only photo; verify its digest')
    mode=p.add_mutually_exclusive_group(); mode.add_argument('--record-new',action='store_true');mode.add_argument('--verify',action='store_true')
    args=p.parse_args(); result=measure(args.photo); path=HERE/'receipt.json'; text=json.dumps(result,indent=2)+'\n'
    if args.record_new:
        with path.open('x') as f: f.write(text)
    elif args.verify: eq(text,path.read_text(),'saved comparison')
    else: print(text,end='');return
    print('PASS: 5 photographed part descriptions; signed and control FALSE/TRUE, candidate TRUE/TRUE; two no-query controls; exact candidate rejected by original catalog. No playback.')

if __name__=='__main__': main()
