#!/usr/bin/python3 -B
"""Run one historical comparison in its own interpreter on the *new* linked driver."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
TRI = HERE.parent
PREVIOUS = TRI/'audio-split-readiness'
SYS = 'unsigned/MochaAud.sys'
MAP = 'MochaAud.map'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def checked(path, expected):
    data = path.read_bytes()
    need(sha256(data).hexdigest() == expected, 'Changed comparison input: '+str(path))
    return data


def previous():
    return json.loads(checked(PREVIOUS/'receipt.json', '43ebdbc0d100799ba0306b64aa2d8ce03785e3151bc36bf4f97f0c5cdb29cfff'))


def pcm(folder):
    checked(TRI/'audio-release-intake/guard.py','4fa688b3d592087242e33123653a4eac1f1bb3425686acc29ffd1f38d06bb9d8')
    sys.path.insert(0,str(TRI/'audio-release-intake'))
    import guard as g
    for rel, digest in g.PINS.items():
        g.base.read(rel,digest)
    sys.path[:0] = [str(g.ROOT/p) for p in (g.base.CONTRACT,g.base.HOST,g.base.TESTS)]
    mod = g.coupled_module()
    mm,crt,builder,nt = (mod.dll(n) for n in g.HOST_NAMES)
    port = g.port_for(mod,(folder/SYS).read_bytes(),(folder/MAP).read_bytes(),False)
    rows = g.discovery(mod,(mm,crt,mod.builder_header(builder),mod.translate(nt)),port,'close-candidate')
    control = previous()['format_comparison']['ports']['split']['queries']
    need(set(rows)=={'short-pcm','stereo-48000','stereo-44100'} and all(rows[k]==control[k] for k in rows),
         'Stock Windows format calls no longer match prior split callbacks')
    return dict(queries=rows,registered_callback=port.identity,system_libraries={n:mod.SHA[n] for n in g.HOST_NAMES})


def guards(folder):
    checked(PREVIOUS/'guards.py','ef86daa9207b033ae32f8eafe11f9bb56d4bbad57779c3ade8c9eaf2e0550cd1')
    checked(TRI/'audio-car-split/playback_replay.py','e97a86c95eb019de7bcd0cd6927f19b9db0460174845972dfe3f5748c82285f7')
    sys.path.insert(0,str(PREVIOUS))
    import guards as old
    link = old.car.linked(folder)
    post,access = old.monitor_suite(folder,True)
    actual = dict(post_RUN=post,monitor_CAR_accesses=access,buffer_returns=old.buffer_returns(link),
                  resume_return={k:old.resume_return(link,drop,True) for k,drop in [('delivered',False),('lost',True)]})
    ref = previous()['playback_guards']['arms']['split']
    for k, v in actual.items():
        need(v==ref[k], 'Playback regression differs: '+k)
    return actual


def catalogs(folder):
    sys.path.insert(0,str(TRI/'audio-release-intake'))
    import intake
    import inventory
    wim_files,_,_,_,_ = intake.baseline()
    releases,_ = inventory.enumerate_files(wim_files)
    reference = previous()['package_inventory']
    groups = {}
    for _,files in releases:
        key = tuple(intake.sha(files[n]) for n in intake.NAMES)
        groups[key] = files
    need({tuple(row['files'][n] for n in intake.NAMES) for row in reference['packages']}==set(groups),
         'Historical package set differs from verified inventory')
    ctr = intake.field.ctl
    raw = (folder/SYS).read_bytes()
    pe = intake.field.pe_info(raw)
    need(pe['cert']==(0,0),'Expected unsigned private link')
    rows=[]
    for key,files in sorted(groups.items()):
        cat,inf,real=(files[n] for n in intake.NAMES)
        verified=intake.verify_catalog_signature(cat)
        need(verified['status']=='verified','Original catalog signature not verified')
        saved=intake.field.named_audio_members(cat)
        named = ctr.catalog_members(cat,{intake.INF:inf,intake.SYS:real},local_names=True)['members']
        need(saved=={n:r['digest'] for n,r in named.items()} and set(saved)=={intake.INF,intake.SYS},
             'Original release is not the expected named pair')
        need(not intake.same_link(real,raw),'An archived release already wraps this exact link; reassess')
        try:
            ctr.catalog_members(cat,{intake.INF:inf,intake.SYS:raw},local_names=True)
        except ValueError as exc:
            error=str(exc)
            need(error=='CAT does not cover final bytes: MochaAud.sys', 'Unexpected CAT error: '+error)
        else:
            raise ValueError('An original catalog covers this candidate; reassess')
        rows.append(dict(files=dict(zip(intake.NAMES,key)),verified_original=True,substituted_sys_error=error))
    return dict(original_copies=len(releases),distinct_releases=len(rows),rows=rows,
                candidate_sip_sha256=pe['sip'],embedded_signature=False,guest_code_integrity_evaluated=False)


if __name__=='__main__':
    need(__debug__,'Run without Python optimization')
    name,folder=sys.argv[1:]
    path=Path(folder).resolve(strict=True)
    out={'pcm':pcm,'guards':guards,'catalogs':catalogs}[name](path)
    out['tested_sys_sha256']=sha256((path/SYS).read_bytes()).hexdigest()
    print(json.dumps(out,sort_keys=True,allow_nan=False))
