#!/usr/bin/python3
"""Recheck only named, existing public audio release bytes. Never extract or install a package."""
import argparse
from collections import Counter
import json
from zipfile import ZipFile

from intake import (CAP, CAT, INF, SYS, NAMES, CANDIDATE_SHA, GUARDED_SHA, HERE, ROOT, IMAGE, IMAGE_SHA,
                    MENU_SHA, WIM_SHA, baseline, field, file_sha, flat, guarded_reference, require, review, sha)

OLD = ROOT/'build/windows-avwifi-15035'
RELEASES = OLD/'package/releases'
R1 = '821845ab4453146472564777de07a76e1a0b5b3cc816797cd54ef7e6eaedd646'
STAGE = 'de44116696bb114cdc7467a10e065f545ca0a6199ed92ee4c15b38f72f848b03'
BUNDLE = 'Mocha-AVWiFi-15035-ARM32.zip'  # historical container name; only the audio triplets are opened
LOOSE = (OLD/'audio-windows/package'/R1, OLD/'audio-windows/package'/STAGE,
         RELEASES/'avwifi-ca4aa5e3-r2b/DISM/AVWiFi/packages/02', ROOT/'build/desktop-peripherals-0yNhIyG7/PAYLOAD/03')
ARCHIVES = (
    (RELEASES/'avwifi-55d8bc6d-r1'/BUNDLE, R1, ('packages/02',)),
    (RELEASES/'avwifi-ca4aa5e3-r2b'/BUNDLE, '20e76d64c5a0c3d895fa5c5d4ff3c3ed1aab8a3f76b95a1a046995179c9a0af3', ('packages/02',)),
    (RELEASES/'avwifi-ca4aa5e3-r2b/Mocha-Onboard-15035-R2b-DISM.zip', 'b1da7a899e77cf63be2aaa6cc7d2b063788c023c92894ac9784bb16af4cbf85f', ('AVWiFi/packages/02',)),
    (RELEASES/'host-122068c10cab'/BUNDLE, '80a51d410a34bcdff32932e5851d7096df42629f148e9be33eca8e87e6d64020', ()),
    (RELEASES/'stage-b501a517-a3bf'/BUNDLE, STAGE, ('packages/02',)),
    (field.RELEASE, field.RELEASE_SHA, ('drivers/audio','rollback/audio')),
)
REAL_SYS = {field.SIGNED, '69b7daee94601a491b775a89d969c1cf9a1496e0b600d44d3545d01bda7be54c',
            'ae6ff2a38fa9c3c6bbaf12beed30ae6a3e9e4071da994b88699f9cbb17e402c7', 'ee77bd57662ee98d7cff8963d10a7818b8e4f2931573858c56684812a20eacda'}


def enumerate_files(wim_files):
    sets = []; empty = []
    for d in LOOSE:
        sets.append((dict(kind='loose',path=d.relative_to(ROOT).as_posix()), flat(d,strict=False)))
    for path, digest, groups in ARCHIVES:
        require(file_sha(path) == digest, 'release archive changed: '+path.name)
        src = dict(kind='archive',path=path.relative_to(ROOT).as_posix(),sha256=digest)
        with ZipFile(path) as z:
            names = {n.casefold() for n in NAMES}
            entries = [i for i in z.infolist() if i.filename.rsplit('/',1)[-1].casefold() in names]
            expected = {d+'/'+n for d in groups for n in NAMES}
            require(len(entries) == len(expected) and {i.filename for i in entries} == expected,
                    'missing, duplicate or unexpected audio entry in '+path.name)
            if not groups: empty.append(dict(**src,named_audio_members=0))
            for group in groups:
                data = {}
                for n in NAMES:
                    i = z.getinfo(group+'/'+n); require(0 < i.file_size <= CAP, 'unexpected archive member size: '+n)
                    data[n] = z.read(i)
                sets.append((dict(**src,member_directory=group),data))
    sets.append((dict(kind='RAM WIM index 1',path=IMAGE.relative_to(ROOT).as_posix(),sha256=IMAGE_SHA,
                      wim_sha256=WIM_SHA,member_directory='MochaTriad/Drivers/Audio'),wim_files))
    return sets,empty


def measure():
    files,der,rows,control,field_fix = baseline(); sources,empty = enumerate_files(files)
    guarded = guarded_reference()
    require(field_fix != guarded, 'two distinct repair controls required')
    packages = {}; public_sources = []
    for src, triplet in sources:
        key = tuple(sha(triplet[n]) for n in NAMES)
        if key not in packages: packages[key] = review(triplet,der,control,guarded)
        public_sources.append(dict(**src,catalog_sha256=key[0],sys_sha256=key[2]))
    groups = sorted(packages.values(),key=lambda p:p['files'][SYS])
    require({p['files'][SYS] for p in groups} == REAL_SYS and len(groups)==4, 'unexpected set of distinct signed programs')
    require((len(sources),len(empty))==(11,1), 'historical release scope changed')
    for p in groups:
        require(p['catalog_primary_signature_verified'] and p['catalog_covers_exact_named_pair'] and p['has_embedded_signature_table'], 'expected intact release')
        require(p['arm_15035_board_model_lines'] and not p['exact_repaired_link'] and not p['eligible_for_separate_ram_review'], 'unexpected release model or repair')
        require(p['exact_field_link']==p['same_audio_leaf_as_console']==(p['files'][SYS]==field.SIGNED), 'unexpected field identity')
    field_check, = [p for p in groups if p['exact_field_link']]
    require(all(field_check['field_anchor_offline_verification'].values()) and all(field_check['field_menu_file_hashes_match'].values()), 'field positive control failed')
    comparisons = {}
    for label, fix, digest in (('discovery-only-diagnostic', field_fix, CANDIDATE_SHA), ('guarded-discovery', guarded, GUARDED_SHA)):
        candidate = review(files | {SYS:fix}, der, control, fix)
        require(candidate['reference_profile'] == label and candidate['reference_sys_sha256'] == digest and
                candidate['exact_repaired_link'] and candidate['same_inf_as_field'] and not candidate['has_embedded_signature_table']
                and not candidate['eligible_for_separate_ram_review'] and not candidate['catalog_covers_exact_named_pair']
                and candidate['coverage_error']=='CAT does not cover final bytes: '+SYS, 'unsigned repair control failed: '+label)
        membership = {}
        for _, triplet in sources:
            cat = sha(triplet[CAT])
            if cat in membership: continue
            try: field.ctl.catalog_members(triplet[CAT], {INF:triplet[INF],SYS:fix}, local_names=True)
            except ValueError as err:
                require(str(err)=='CAT does not cover final bytes: '+SYS, 'unexpected catalog check failure')
                membership[cat] = False
            else: raise AssertionError('release catalog covers '+label+'; investigate real package')
        require(len(membership) == 4, 'expected all four distinct intact catalogs')
        comparisons[label] = dict(sys_sha256=digest, original_catalogs_cover_sys=membership, original_field_catalog_with_unsigned_sys=candidate)
    return dict(kind='read-only signed speaker release review',
                scope='Four enumerated loose audio triplets, five pinned historical archives, two audio triplets in the pinned R6 archive, one packed field WIM. No other disks or packages inferred.',
                sources=public_sources,archives_without_audio=empty,source_kinds=dict(Counter(x['kind'] for x in public_sources)),
                distinct_triplets=len(groups),packages=groups,field_menu=dict(sha256=MENU_SHA,pinned_rows=rows),
                offline_return_profile='guarded-discovery', repair_comparisons=comparisons,
                eligible_packages=sum(p['eligible_for_separate_ram_review'] for p in groups),guest_code_integrity_evaluated=False,
                driver_loaded=False,device_or_vm_used=False,physical_playback_tested=False)


def main():
    ap = argparse.ArgumentParser(description=__doc__); mode=ap.add_mutually_exclusive_group()
    mode.add_argument('--record-new',action='store_true'); mode.add_argument('--verify',action='store_true'); args=ap.parse_args()
    data=measure(); text=json.dumps(data,indent=2)+'\n'; path=HERE/'inventory.json'
    if args.record_new:
        with path.open('x') as f: f.write(text)
    elif args.verify: require(text==path.read_text(),'published inventory mismatch')
    else: print(text,end=''); return
    print('PASS: 11 release copies, 4 distinct signed packages, 0 signed repairs; all four catalogues reject both unsigned repair references. Field anchor and menu pins checked.')

if __name__=='__main__': main()
