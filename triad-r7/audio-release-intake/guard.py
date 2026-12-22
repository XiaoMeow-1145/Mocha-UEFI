#!/usr/bin/python3 -B
"""Check discovery and the running DMA monitor on the *same* four private ARMNT links.

Default: print JSON. --verify compares a fresh run with guard.json. --record uses
exclusive create. No driver, package, guest or audio device is started.
"""
import argparse
from collections import deque
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import stat
import struct
import subprocess
import sys
from zipfile import ZipFile

sys.dont_write_bytecode = True
HERE = Path(__file__).absolute().parent
sys.path.insert(0, str(HERE))
import behavior as base

ROOT = base.ROOT
GUARDED = 'build/windows-triad-r7/audio-host-proposal-1'
FIELD = base.FIELD
ARCHIVE = base.DELTA + '/r6-avwifi-8e2ed51f-r1-evidence/HOST-INPUTS.zip'
CLANG = 'desktop/.build/tools/usr/lib/llvm-18/bin/clang'
WDK = '.deps/wdk-rs5'
PROBE = 'audio-speaker/tests/arm_layout.c'
PUBLIC = 'audio-windows/board.h'
PRIVATE = 'audio-speaker/mocha_speaker.h'
BOARD_C = 'audio-speaker/board.c'
COUPLED = 'triad-r7/audio-field-decision/check.py'
HOST_NAMES = ('MMDevAPI.dll', 'msvcrt.dll', 'AudioEndpointBuilder.dll', 'ntdll.dll')
OLD_LAYOUT = 'd794fe142938b14e77471f17ed49b3df1627613b6970375cbebb7ead0d5cec63'
NEW_LAYOUT = '0f63ea7d2b1f7f6275c5625a49a649d89081e7134881efa913d1b2574d6ba1f8'
PAIRS = {
    'field-control': (base.R6_LINK, base.R6_MAP),
    'field-candidate': ('f2cdad6d897e9b78c3ba7151f429a148cadaba1fe3487a01587c1150e7a1fede',
                        '196d1ba4ea0d9c3fd0b00dc71ba07cea4aed812bd4c17f894c888e18d14acc58'),
    'guarded-control': ('b51b681275787d30a96f010f8236bff1042af115aecaa990bb35065ec7af5d9d',
                        '51e5e0bdfdc9f8fa523450e911fcb22be4fda74a91ed2c8ad455ed594b8bd1d6'),
    'guarded-candidate': ('e8470763ccbbde80e55ce96f5ec24150ee2fd3b3bdf30a65901baded9ef58fb4',
                          'cc36bc26e4c807fa5bb96ed50cc9374a766f0089ba1af99ee59d7489692b7260'),
}
PINS = {
    'triad-r7/audio-release-intake/behavior.py': '33efee39192cf4c8d2e7638849e3df786690d4126f41f6c986975169b01ff79b',
    COUPLED: 'adab272ee2a6728b72e0cf0f2ad76e193a44ecbbb3a2eb9e609eb80d58fbb9ac',
    'triad-r7/audio-field-proposal/field.py': 'f24f6b1ae45f6a59b80843db4b98915ac6ecd889c737ab7322a4f9576e4d9d19',
    'windows-desktop/avwifi-package/catalogs.py': '405ad1fcde0068378e0b2f5c434f4a9044beda33acad7b6915b4875cb485eea1',
    **{k:v for k,v in base.PINS.items() if k not in (base.TESTS+'replay_audio.py',base.TESTS+'arm_audio_host.py',
                                                     base.TESTS+'speaker_model.py',base.CONTRACT+'registration.py')},
}
FBUILD = 'bc2d4cf8633c0c6bff78444659375b1e253ebe525d29b1d82cf10fbc2c4f8d0a'
GBUILD = '2d1e36bb8535551a4112cbe6b3db22b7e7cde16175972e3ad89ae62e0b154dde'
BUILD_HASH = {'control':'c4fe70152a9f47c777db635a3aae9b80b82c6f38d1989e9ef6c81ed1dbbaa197',
              'candidate':'c1c852aab2c82539c99519293f41ca47cd7a3550ef9eced087cfed036c1c5e62'}
ARCHIVE_HASH = '975642319b96ce4f7c6f9f4cba44f5b1037097514623aad07e928c551d537962'
NOMINAL = 192000


def arm_layout(probe, public, private, manifest):
    """Compile only the offsetof array to stdout; a memfd supplies the WDK case-fold overlay."""
    kit, llvm = ROOT/WDK, ROOT/'desktop/.build/tools/usr'
    include = [kit/d for d in ('Include/10.0.17763.0/km','Include/10.0.17763.0/shared',
                               'Include/10.0.17763.0/km/crt','VC/14.15.26726/include')]
    roots = [{'type':'directory','name':str(d),'contents':[
        {'type':'file','name':p.name,'external-contents':str(p)} for p in sorted(d.iterdir()) if p.is_file()]}
             for d in include]
    outer, inner = b'#include "../mocha_speaker.h"', b'#include "../audio-windows/board.h"'
    assert probe.count(outer) == private.count(inner) == 1
    src = probe.replace(outer,private.replace(inner,public))
    fields = ['sizeof']+re.findall(r'FIELD_OFFSET\(MOCHA_BOARD, (\w+)\)',probe.decode('ascii'))
    assert len(fields) == len(set(fields)) == 21
    fd = os.memfd_create('mocha-wdk-layout-overlay')
    try:
        os.write(fd,json.dumps({'version':0,'case-sensitive':False,'roots':roots}).encode())
        os.lseek(fd,0,os.SEEK_SET)
        cmd = [str(base.regular(CLANG)), '-target','thumbv7-pc-windows-msvc','-fms-compatibility-version=19.15',
               '-fms-extensions','-D_ARM_=1','-D_KERNEL_MODE=1','-D_WIN32_WINNT=0x0A00','-DNTDDI_VERSION=0x0A000003',
               '-ivfsoverlay',f'/proc/self/fd/{fd}',*[a for d in include for a in ('-isystem',str(d))],
               '-Wno-everything','-H','-S','-emit-llvm','-x','c','-','-o','-']
        cp = subprocess.run(cmd,input=src,stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=90,
                            pass_fds=(fd,),env=dict(os.environ,LC_ALL='C',LD_LIBRARY_PATH=':'.join(map(str,
                                (llvm/'lib/x86_64-linux-gnu',llvm/'lib/llvm-18/lib')))))
    finally:
        os.close(fd)
    constants = re.findall(rb'^@boardLayout = .*?constant \[21 x i32\] \[([^\]]+)\]',cp.stdout,re.M)
    assert len(constants) == 1
    values = [int(x) for x in re.findall(rb'i32 (\d+)',constants[0])]
    assert len(values) == len(fields)
    # Only hash headers the compiler actually consumed; the overlay itself just maps file names.
    casefold = {p.casefold():p for p in manifest['files']}
    headers = {}
    for line in cp.stderr.decode().splitlines():
        match = re.fullmatch(r'\.+ (/.+)',line)
        if not match:
            continue
        p = Path(match[1])
        if p.is_relative_to(kit):
            key = casefold[p.relative_to(kit).as_posix().casefold()]
            h = manifest['files'][key]['sha256']
            headers[WDK+'/'+key] = base.stream_hash(WDK+'/'+key,h)
        else:
            assert p.is_relative_to(llvm), 'unexpected native compiler include: '+str(p)
            rel = p.resolve(strict=True).relative_to(ROOT).as_posix()
            headers[rel] = base.digest(base.regular(rel).read_bytes())
    assert any(p.lower().endswith('/ntddk.h') for p in headers)
    return dict(zip(fields,values,strict=True)),headers


def select_arms():
    builds = json.loads(base.read(FIELD+'/pair.json',FBUILD)),json.loads(base.read(GUARDED+'/pair.json',GBUILD))
    f,g = builds
    assert f['changed_objects'] == ['filters.obj'] and f['changed_sources'] == g['changed_sources'] == ['audio-windows/filters.cpp']
    assert f['control_objects']['board.obj'] == f['candidate_objects']['board.obj']
    assert all(f['control_objects'][x] == f['candidate_objects'][x] for x in f['control_objects'] if x!='filters.obj')
    assert f['control']['archived_unsigned_sha256'] == f['control']['rebuilt_sha256'] == base.R6_LINK
    base.stream_hash(ARCHIVE,ARCHIVE_HASH)
    names = {'drivers/audio/MochaAud.sys':base.R6_LINK,
             'receipts/audio-build.json':'f46fbeb010b3b56ebb14821c6dea68a755bfd3ee41e847d468dffeba87971184',
             **{'source/'+n:f['historical_sources'][n] for n in (PUBLIC,PRIVATE,BOARD_C)}}
    held = {}
    with ZipFile(base.regular(ARCHIVE)) as z:
        for n,pin in names.items():
            entries = [i for i in z.infolist() if i.filename==n]
            assert len(entries)==1 and entries[0].file_size<=65536 and stat.S_IFMT(entries[0].external_attr>>16) in (0,stat.S_IFREG)
            held[n] = base.checked(z.read(entries[0]),pin,n)
    old_build = json.loads(held['receipts/audio-build.json'])
    for n in (PUBLIC,PRIVATE,BOARD_C):
        assert old_build['sources'][n]['sha256'] == names['source/'+n]
    assert old_build['sys_sha256'] == base.R6_LINK and not old_build['endpoint_only']
    compiler_pin = '8ef402d453d1ba4902e4ee0f0f847f6cfa01400c95aa43c24e97818b9c0e3f45'
    compiler = base.stream_hash(CLANG,compiler_pin)
    manifest_pin = 'f50c9fdf176e25570b0ef351a6f14d74f4beeaec692c966f02cd13740d46d28f'
    manifest = json.loads(base.read(WDK+'/manifest.json',manifest_pin))
    probe = base.read(PROBE,'cf214c042960e61fe56d617ba19409949c8837c9577145793f10e0ac673f71f9')
    layouts, used_headers, arms = {},None,{}
    for label,(sys_sha,map_sha) in PAIRS.items():
        family, side = label.split('-')
        field = family == 'field'
        d = (FIELD if field else GUARDED)+'/'+side
        img_path = d+('/MochaAud.sys' if field else '/unsigned/MochaAud.sys')
        map_path = d+'/MochaAud.map'
        raw, linkmap = base.read(img_path,sys_sha),base.read(map_path,map_sha)
        if field:
            assert (f[side]['rebuilt_sha256' if side=='control' else 'sha256'],f[side]['map_sha256']) == (sys_sha,map_sha)
            if side=='control':
                assert raw == held['drivers/audio/MochaAud.sys'] and linkmap == base.read(base.COMP+'/MochaAud.map',map_sha)
            layout_path, layout_sha = base.COMP+'/arm-layout.json',OLD_LAYOUT
            pub,priv = (held['source/'+n] for n in (PUBLIC,PRIVATE))
            source = names['source/'+BOARD_C]
            provenance = dict(receipt=FIELD+'/pair.json',receipt_sha256=FBUILD,
                              board_obj_sha256_in_link_receipt=f[side+'_objects']['board.obj'],
                              layout_origin='Field replay companion, independently recompiled from the exact archived board headers; only filters.obj changed across this pair.')
        else:
            build = json.loads(base.read(d+'/build.json',BUILD_HASH[side]))
            assert build['target']=='ARMNT 15035' and not build['endpoint_only']
            assert (build['sys_sha256'],build['map_sha256']) == (sys_sha,map_sha) and g[side+'_sys']==sys_sha
            pub,priv = (base.read(n,build['sources'][n]['sha256']) for n in (PUBLIC,PRIVATE))
            source = base.digest(base.read(BOARD_C,build['sources'][BOARD_C]['sha256']))
            layout_path, layout_sha = d+'/arm-layout.json',NEW_LAYOUT
            provenance = dict(receipt=d+'/build.json',receipt_sha256=BUILD_HASH[side],
                              layout_origin='This link directory has its own MSVC layout; also recompiled from its build-matched live headers.')
        layout = base.read(layout_path,layout_sha)
        if family not in layouts:
            compiled,headers = arm_layout(probe,pub,priv,manifest)
            layouts[family] = (base.digest(pub),base.digest(priv),compiled)
            if used_headers is not None:
                assert headers == used_headers
            used_headers = headers
        assert layouts[family] == (base.digest(pub),base.digest(priv),json.loads(layout))
        provenance.update(sys=img_path,sys_sha256=sys_sha,map=map_path,map_sha256=map_sha,
                          layout=layout_path,layout_sha256=layout_sha,layout_values=json.loads(layout),
                          public_header_sha256=base.digest(pub),private_header_sha256=base.digest(priv),board_source_sha256=source)
        arms[label] = (raw,linkmap,layout,provenance)
    assert layouts['field'][2]['sizeof'] == 344 and layouts['guarded'][2]['sizeof'] == 360
    evidence = dict(archive=ARCHIVE,archive_sha256=ARCHIVE_HASH,archive_members=names,field_pair_receipt_sha256=FBUILD,
                    guarded_pair_receipt_sha256=GBUILD,compiler=CLANG,compiler_sha256=compiler,
                    target='thumbv7-pc-windows-msvc, MS compatibility 19.15',probe=PROBE,probe_sha256=base.digest(probe),
                    wdk_manifest_sha256=manifest_pin,include_hashes=used_headers,layout_checks='All 21 values checked. No layout file is claimed to be inside the field ZIP.')
    return arms,evidence


def coupled_module():
    spec = importlib.util.spec_from_file_location('mocha_field_coupled_replay',base.regular(COUPLED))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def port_for(mod,raw,linkmap,field):
    from formats import BASIC,GET,SET,binding
    from compare import map_address
    from replay import DriverImage
    from inputs import RANGE_HASH
    class Port(mod.Miniport):
        # Use the existing submit() and coupled I/O bridge. The two families have different registered flags.
        def __init__(self):
            self.img = d = DriverImage(raw)
            directory = d.pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
            assert (directory.VirtualAddress,directory.Size) == (0,0) and d.pe.verify_checksum()
            text = linkmap.decode('ascii').replace('\r\n','\n')
            wave = map_address(text,mod.WAVE,d)
            handler = map_address(text,mod.PROP,d)
            flags = BASIC|SET|(0 if field else GET)
            self.cb = binding(d,wave,handler,flags)
            p0 = d.words(d.words(wave,12)[4],16)
            ptr, = d.words(p0[9],1)
            size, = d.words(ptr,1)
            off = d.checked_rva(ptr,size)
            self.range = bytes(d.image[off:off+size])
            assert (p0[8],size,base.digest(self.range))==(1,88,RANGE_HASH)
            self.board = {n:map_address(text,n,d,'board.obj') for n in ('MochaBoardState','Monitor')}
            for va in self.board.values():
                d.checked_rva(va,2,executable=True)
            self.identity = dict(wave_rva=hex(wave-d.base),property_item_rva=hex(self.cb[0]-d.base),
                                 property_handler_thumb_rva=hex(self.cb[1]-d.base),declared_flags=hex(flags),range_rva=hex(off),
                                 range_sha256=base.digest(self.range),board_entry_rvas={n:hex(a-d.base) for n,a in self.board.items()})
    return Port()


def discovery(mod,images,port,label):
    mm,crt,header,dos = images
    result = {}
    for case,fmt in [('short-pcm',header),('stereo-48000',mod.host.complete(header,48000)),
                     ('stereo-44100',mod.host.complete(header,44100))]:
        h = mod.CoupledReplay(mm,crt,dos,fmt,port)
        hr,yes = h.run()
        defer = label.endswith('candidate') and case=='short-pcm'
        want = mod.NOT_SUPPORTED if defer else mod.SUCCESS if case=='stereo-48000' else mod.NO_MATCH
        assert (h.proposal,hr,yes) == (want,0,int(defer or case=='stereo-48000'))
        assert len(h.calls)==1 and h.calls[0]['format_sha256']==base.digest(fmt)
        assert h.io == ([mod.host.P,mod.host.RSIZE,mod.host.RDATA] if defer else [mod.host.P])
        assert h.pcs[0x229f8]==int(defer) and h.compares==(3 if defer else 0)
        assert h.range_results == ([(0,1)] if defer else [])
        result[case] = dict(bytes=len(fmt),callback=h.calls[0],io=h.events,io_hresult=[f'0x{x:08x}' for x in h.io_hr],
                            compared_guids=h.compares,range_matcher_calls=h.pcs[0x229f8],method_hresult=f'0x{hr:08x}',supported=bool(yes))
    return result


def monitor(files,port,guarded,rate):
    from pinned_arm import AMP,BOARD
    from runtime_progress import ClockedBoard
    from unicorn import UC_HOOK_CODE
    b = ClockedBoard(files)
    hits = {n:0 for n in port.board}
    def reached(u,pc,n,name):
        hits[name] += 1
    for n,va in port.board.items():
        assert b.syms[n] == va
        b.u.hook_add(UC_HOOK_CODE,reached,n,va,va)
    assert b.state(3)==0 and b.field('running',1) and len(b.chips.unmutes)==2 and all(b.chips.sws(a) for a in AMP)
    rates = [NOMINAL,rate]
    b.events = deque((500000,r,'') for r in rates)
    startup_reads = b.dma_reads
    b.residue_reads.clear()
    b.status_reads.clear()
    b.call('Monitor',BOARD)
    assert b.monitor==2 and not b.events and len(b.waits)==3 and hits=={'MochaBoardState':1,'Monitor':1}
    running,started,fault = (bool(b.field(x,1)) for x in ('running','started','fault'))
    state = b.field('state')
    legs = {'0x%02x'%a:dict(parked=bool(b.chips.parked(a)),switching=bool(b.chips.sws(a)),
                             sys_ctrl=hex(b.chips.reg[a,9]),audio_ctrl=hex(b.chips.reg[a,6])) for a in AMP}
    fault_expected = guarded and rate!=NOMINAL
    assert fault==fault_expected and running==started==not_fault(fault_expected) and state==(0 if fault else 3)
    assert all(s['parked']==fault and s['switching']!=fault for s in legs.values())
    assert [s[0] for s in b.waits] == [True,True,not fault]
    reads = [b.waits[i+1][1]-b.waits[i][1] for i in range(2)]
    assert sum(reads)==len(b.residue_reads) and all(x>0 if guarded else x==0 for x in reads)
    assert b.waits[1][3]>b.waits[0][3]  # nominal priming window also checked the amps
    retry = {}
    if fault:
        for what,n in [('suspend',4),('run',3)]:
            rc = b.state(n)
            retry[what] = f'0x{rc:08x}'
            assert rc and b.field('fault',1) and all(b.chips.parked(a) for a in AMP)
    assert b.state(0)==0 and not b.field('fault',1) and all(b.chips.parked(a) for a in AMP)
    return dict(windows=[dict(interval_us=500000,bytes_per_second=r,residue_reads=rd) for r,rd in zip(rates,reads,strict=True)],
                startup_residue_reads=startup_reads,monitor_residue_reads=len(b.residue_reads),monitor_residue_values=b.residue_reads,
                monitor_status_reads=len(b.status_reads),outcome_before_explicit_STOP=dict(state=state,running=running,started=started,
                fault_latched=fault,amplifiers=legs),retry_before_explicit_STOP=retry,explicit_STOP_cleared_fault_and_parked_pair=True)


def not_fault(value):
    return not value


def measure():
    if not __debug__:
        raise ValueError('Run without Python -O; model assertions are required.')
    for name,pin in PINS.items():
        base.read(name,pin)
    sys.path[:0] = [str(ROOT/d) for d in (base.CONTRACT,base.HOST,base.TESTS)]
    import pefile
    import unicorn
    mod = coupled_module()
    arms,layout_evidence = select_arms()
    wim_sha = base.stream_hash(base.WIM,'527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178')
    tool_sha = base.stream_hash(base.WIMTOOL,'89a80fe9be984b48056f273d97ab675ba4cd3df4246edc697836cfa0414e2f36')
    mm,crt,builder,ntdll = (mod.dll(n) for n in HOST_NAMES)
    images = (mm,crt,mod.builder_header(builder),mod.translate(ntdll))
    results = {}
    for label,(raw,linkmap,layout,provenance) in arms.items():
        field = label.startswith('field-')
        port = port_for(mod,raw,linkmap,field)
        host = discovery(mod,images,port,label)
        files = base.MemoryFiles({'unsigned/MochaAud.sys':raw,'MochaAud.map':linkmap,'arm-layout.json':layout,
                                 'build.json':json.dumps({'sys_sha256':base.digest(raw)}).encode()})
        board = {case:monitor(files,port,not field,rate) for case,rate in [('healthy',NOMINAL),('post-RUN-stall',0),('post-RUN-44100',176400)]}
        both_park = all(board[c]['outcome_before_explicit_STOP']['fault_latched'] and all(a['parked'] for a in
                        board[c]['outcome_before_explicit_STOP']['amplifiers'].values()) for c in ('post-RUN-stall','post-RUN-44100'))
        results[label] = dict(inputs=provenance,linked_entries=port.identity,discovery=host,monitor=board,
                              accepts_short_pcm=host['short-pcm']['supported'],parks_on_both_injected_faults=both_park,
                              passes_both_in_this_model=host['short-pcm']['supported'] and both_park)
    assert [k for k,v in results.items() if v['passes_both_in_this_model']]==['guarded-candidate']
    return dict(kind='same-image coupled discovery and live RUN monitor replay, private ARMNT links',arms=results,
                counts=dict(unsigned_links=len(results),host_decisions=sum(len(v['discovery']) for v in results.values()),
                            monitor_cases=sum(len(v['monitor']) for v in results.values()),
                            compiled_layout_families=2,per_link_layout_checks=4),layout_proof=layout_evidence,
                host=dict(wim=base.WIM,wim_sha256=wim_sha,reader=base.WIMTOOL,reader_sha256=tool_sha,index=1,
                          dll_sha256={n:mod.SHA[n] for n in HOST_NAMES},header_sha256=base.digest(images[2])),
                helpers_sha256=PINS,versions=dict(python=platform.python_version(),pefile=pefile.__version__,unicorn=unicorn.__version__),
                boundary=['The method, driver property callback, MochaBoardState and Monitor execute linked ARM instructions. The coupled I/O transport, kernel waits, timer, bank counters, DMA, chips and controls are modeled.',
                          'Each monitor test completes healthy startup and a nominal 500 ms monitoring interval before its second 500 ms interval. Before explicit STOP distinguishes protective parking from caller cleanup.',
                          'Unsigned development links, not cataloged releases. No package/signing operation or policy evaluation. No guest, physical timing or speaker measurement, audio playback, endpoint creation, installability or deployment claim.'])


if __name__=='__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    flags = ap.add_mutually_exclusive_group()
    flags.add_argument('--verify',action='store_true')
    flags.add_argument('--record',action='store_true')
    args = ap.parse_args()
    result = measure()
    text = json.dumps(result,sort_keys=True,indent=2)+'\n'
    output = HERE/'guard.json'
    if args.verify:
        if base.regular(output.relative_to(ROOT)).read_text(encoding='ascii') != text:
            raise SystemExit('Fresh measurements differ from guard.json')
        print('Verified:',result['counts'])
    elif args.record:
        with output.open('x',encoding='ascii') as f:
            f.write(text)
        print('Recorded:',result['counts'])
    else:
        sys.stdout.write(text)
