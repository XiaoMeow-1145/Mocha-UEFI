#!/usr/bin/python3
"""Relink the historical MochaAud from its verified archive, then change only filters.obj."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
import field as f


def builder():
    path = f.ROOT / 'audio-windows/build.py'
    f.checked(path.read_bytes(), 'dc7a7aadb060ce9344ea236f5521707b220ac4d01d92c7e346f6f145d5e16453', 'audio builder')
    spec = importlib.util.spec_from_file_location('held_audio_builder', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def write_new(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as out:
        out.write(data)


def build(work, save):
    manifest, hist, src, signed, original = f.held()
    cc = builder()
    wdk_count = cc.wdk.verified_inputs()
    f.need(cc.EXTRA == hist['extra_kit_sha256'], 'historical audio kit')
    for name, pin in cc.EXTRA.items():
        f.checked((cc.KIT / name).read_bytes(), pin, name)
    tree = work / 'src'
    for name, raw in src.items():
        write_new(tree/name, raw)
    # Use the known build.py driver compile and link recipe, omitting the non-driver EXE/layout tests.
    host = cc.wdk.KIT / 'VC/14.15.26726/bin/Hostx64'
    arm = work / 'arm'
    arm.mkdir()
    for p in (host/'arm').iterdir():
        (arm/p.name).symlink_to(p)
    (arm/'c1xx.dll').symlink_to(cc.KIT/'c1xx.dll')
    dirs = {k:str(work/k.lower()) for k in ('HOME','TMPDIR','XDG_DATA_HOME','XDG_CONFIG_HOME','XDG_CACHE_HOME')}
    for d in dirs.values():
        Path(d).mkdir()
    env = dict(os.environ, **dirs, WINEPREFIX=str(work/'wine'), WINEARCH='win64', WINEDEBUG='-all',
               WINEPATH=cc.win(arm)+';'+cc.win(host/'x64'), WINEESYNC='0', VSLANG='1033',
               VSCMD_SKIP_SENDTELEMETRY='1', WINEDLLOVERRIDES='mscoree,mshtml,winemenubuilder.exe=')
    flags = ['/nologo','/c','/kernel','/GS','/O1','/Gy','/guard:cf','/Zl','/W3','/D_ARM_=1',
             '/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A000003']
    flags += ['/I'+cc.win(cc.wdk.KIT / inc) for inc in cc.wdk.INCLUDES if '/wdf/' not in inc]
    libs = ['portcls.lib', 'ks.lib', 'ntoskrnl.lib', 'hal.lib', 'bufferoverflowfastfailk.lib',
            'cfg_support_v1.lib', 'libcntpr.lib']
    ldflags = ['/nologo','/machine:arm','/driver','/subsystem:native,10.00','/entry:GsDriverEntry','/nodefaultlib',
               '/Brepro','/opt:ref','/opt:icf','/dynamicbase','/nxcompat','/guard:cf','/integritycheck']
    objs = {name: work/(Path(name).stem+'.obj') for name in f.UNITS}
    image, linkmap = work/'MochaAud.sys', work/'MochaAud.map'
    def invoke(tool, *args):
        subprocess.run(['wine',str(arm/tool),*args], env=env, cwd=work, check=True, timeout=180)
    def compile_one(name):
        lang = ['/TP','/GR-'] if name.endswith('.cpp') else ['/TC']
        invoke('cl.exe', *flags, *lang, '/Fo'+cc.win(objs[name]), cc.win(tree/name))
    def link():
        invoke('link.exe', *ldflags, '/out:'+cc.win(image), '/map:'+cc.win(linkmap), *map(cc.win, objs.values()),
               '/libpath:'+cc.win(cc.KIT), '/libpath:'+cc.win(cc.wdk.KIT/cc.wdk.LIBDIRS[0]), *libs)
        return image.read_bytes(), linkmap.read_bytes()
    def objhash():
        return {p.name:cc.digest(p) for p in objs.values()}
    try:
        subprocess.run(['wine','cmd','/d','/c','exit /b 0'], env=env, cwd=work, timeout=600, check=True)
        for name in f.UNITS:
            compile_one(name)
        control, cm = link()
        proof = f.proof(signed, original, control, cm, manifest)  # must pass before patch/second link
        co = objhash()
        print('Control: identical unsigned SYS, signed content and all field map records; raw map identical:',
              proof['map_byte_identical'], flush=True)
        (tree/f.FILTER).write_bytes(f.proposed(src[f.FILTER]))
        compile_one(f.FILTER)
        cand, nm = link()
        no = objhash()
        ci = f.pe_info(cand)
        f.need([k for k in co if co[k]!=no[k]] == ['filters.obj'] and cand != control and
               ci['cert'] == (0,0) and ci['sip'] != f.SIP and ci['imports'] == f.pe_info(control)['imports'],
               'changed objects, unsigned candidate or imports')
        f.need(all((tree/n).read_bytes() == (f.proposed(v) if n==f.FILTER else v) for n,v in src.items()),
               'unintended staged change')
        # These are compiler-output hashes from this invocation; COFF header timestamps need not reproduce.
        # Both links used the same five unchanged physical object files, including board.obj and codec.obj.
        pair = dict(field_archive=str(f.RELEASE.relative_to(f.ROOT)), field_archive_sha256=f.RELEASE_SHA,
                    host_inputs=str(f.HOST.relative_to(f.ROOT)), host_inputs_sha256=f.HOST_SHA,
                    sys_member=f.SYS_MEMBER, inf_member=f.INF_MEMBER, build_member=f.BUILD_MEMBER,
                    companion_map=str(f.COMPANION.relative_to(f.ROOT)), target=hist['target'],
                    hardware_id=f.HWID, driver_ver=f.DRIVERVER, field_inf_sha256=f.INF,
                    inf_equal_in_both_archives=True, board_commit=hist['board_commit'], compiler=hist['compiler'],
                    kit=hist['kit'], wdk_manifest_inputs_checked=wdk_count, extra_kit_sha256=cc.EXTRA,
                    historical_sources={k:v['sha256'] for k,v in hist['sources'].items()},
                    patch=str(f.PATCH.relative_to(f.ROOT)), patch_sha256=f.PATCH_SHA, changed_sources=[f.FILTER],
                    candidate_filter_sha256=f.FILTER_NEW, control=proof,
                    candidate=dict(sha256=f.sha(cand),sip_sha256=ci['sip'],bytes=len(cand),map_sha256=f.sha(nm),
                                   security_directory=[0,0],imports_equal_to_field=True),
                    control_objects=co,candidate_objects=no,changed_objects=['filters.obj'],
                    historical_object_hashes_claimed=False, no_catalog_or_inf_emitted=True)
        if save:
            for label, raw, mp in [('control',control,cm),('candidate',cand,nm)]:
                write_new(f.OUT/label/'MochaAud.sys',raw)
                write_new(f.OUT/label/'MochaAud.map',mp)
            write_new(f.OUT/'pair.json',(json.dumps(pair,indent=2)+'\n').encode())
        else:
            for label, data, mp in [('control',control,cm),('candidate',cand,nm)]:
                saved_map = (f.OUT/label/'MochaAud.map').read_bytes()
                f.need(data == (f.OUT/label/'MochaAud.sys').read_bytes() and
                       f.map_records(mp) == f.map_records(saved_map), 'repeat link mismatch: '+label)
                print(label, 'repeat SYS byte-identical, MAP records identical; repeat raw MAP:',f.sha(mp))
        print('Unsigned candidate:',f.sha(cand),flush=True)
    finally:
        subprocess.run(['wineserver','-k'],env=env,cwd=work,timeout=20,check=False)
        subprocess.run(['wineserver','-w'],env=env,cwd=work,timeout=20,check=False)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--rebuild-check',action='store_true',help='rebuild in scratch and compare saved SYS/MAP; no overwrite')
    args = p.parse_args()
    f.need(f.OUT.resolve() == f.OUT, 'private output directory must not be a symlink')
    if args.rebuild_check:
        f.need((f.OUT/'pair.json').is_file(), 'expected saved field pair')
    else:
        f.OUT.mkdir(exist_ok=True)
        f.need(not any(f.OUT.iterdir()), 'private field output already occupied')
    with TemporaryDirectory(prefix='.work-',dir=f.OUT) as d:
        build(Path(d), not args.rebuild_check)


if __name__ == '__main__':
    main()
