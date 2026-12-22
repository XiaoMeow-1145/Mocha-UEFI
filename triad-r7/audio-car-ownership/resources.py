#!/usr/bin/python3
"""Offline menu-9 AUD0 resource and ARMNT MapResources evidence. No device/VM or package operation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from xml.etree import ElementTree as ET
from zipfile import ZipFile

sys.dont_write_bytecode = True
import capstone
from unicorn import UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
                               UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_SP)

ROOT = Path(__file__).resolve().parents[2]
TRI = ROOT / 'triad-r7'
BUILD = ROOT / 'build/windows-triad-r7'
BOARD = BUILD / 'passive-board'
PHOTO = TRI / '2026-12-04-passive-audio-host-path.json'
MEDIA = BUILD / 'ram-passive-audio-host-path-2'
IMAGE = MEDIA / 'mocha-triad-passive-audio-host-path-2.img'
HIST = BUILD / 'audio-field-proposal-1'
CUR = BUILD / 'audio-host-proposal-1/control'
PHOTO_SHA = '2d90cc10f1faad6beaa8045fb919480d0e1a68ab882df0167a5d024c627bd8b5'
MEDIA_SHA = '6cdd8b293a6c791277bfa11a4324591198013072f7b28e6d5007302324909672'
BOARD_SHA = '75a6526f40bf1ed444d1970897a2fd18807cd2131fc7430fa00392395e4da0fa'
IMAGE_SHA = '79aba4c268166f93c5be8091edf71b562d126641827d1041c29a4df8a653e3ff'
PREFIX_SHA = '10f06f2fa4cfa385f95fa0fe8d42631a929f0d8d99eda6b7fddb95698cff3444'
WIM_SHA = '2d438ddbc45588db811ded12252c5c5f40806c37a7ed8ce62e6b422304388d48'
FIELD_SHA = '69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d'
INF_SHA = '90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d'
CUR_SHA = 'b51b681275787d30a96f010f8236bff1042af115aecaa990bb35065ec7af5d9d'
DSDT_SHA = 'ed1aa7b1f329c4bd16636b6cd4df8bb22220eb79ea17274b38e4237945e11aa5'
SSDT_SHA = 'b1eb27d826af58bc55201a698061c3aab806900ac4be76798ea5cf82a9c084fc'
PAIR_SHA = 'bc2d4cf8633c0c6bff78444659375b1e253ebe525d29b1d82cf10fbc2c4f8d0a'
CUR_BUILD_SHA = 'c4fe70152a9f47c777db635a3aae9b80b82c6f38d1989e9ef6c81ed1dbbaa197'
PARSE_SHA = 'f3f59710c4a7b75e922a572e952464b50d0d9231d5fbbe61613341e996d38b63'
CONFIG, NOMEM = 0xc0000182, 0xc000009a
SLOTS = 'Car PmcOut PinDap PinBus GpioN GpioW GpioC Bus DmaGlobal DmaChannel Apbif I2sRoute I2s'.split()


def check(ok, context):
    if not ok:
        raise ValueError(context)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(path, expected):
    check(path.is_file() and not path.is_symlink(), 'expected regular evidence: ' + str(path))
    with path.open('rb') as f:
        check(hashlib.file_digest(f, 'sha256').hexdigest() == expected, 'changed evidence: ' + str(path))


def pinned(path, expected):
    digest(path, expected)
    return path.read_bytes()


def script(path, expected):
    digest(path, expected)
    return runpy.run_path(str(path))


def rel(path):
    return path.relative_to(ROOT).as_posix()


def menu(work):
    photo = json.loads(pinned(PHOTO, PHOTO_SHA))
    meta = json.loads(pinned(MEDIA/'verification.json', MEDIA_SHA))
    board = json.loads(pinned(BOARD/'verification.json', BOARD_SHA))
    digest(IMAGE, IMAGE_SHA)
    obs = photo['target_after']; model = r'ACPI\MOCH0002'
    check(((TRI/photo['image']['path']).resolve(), photo['image']['host_sha256'], meta['image'], meta['sha256'],
           IMAGE.stat().st_size, photo['console']['selection']) == (IMAGE, IMAGE_SHA, IMAGE.name, IMAGE_SHA, 269516800, 9), 'wrong menu image')
    check(obs == photo['target_before'] and (obs['instance'], obs['problem'], photo['render_endpoint']['state']) ==
          (model+r'\0', 0, 'not-present') and photo['limits']['audio_client_or_pin_opened_by_menu9'] is False, 'field observation boundary')
    disk = board['layout']['disk_offset']; page = board['layout']['page_bytes']; nm = pinned(BOARD/'firmware.nm', board['nm_sha256']).decode()
    symbols = {s:int(v,16) for v,s in re.findall(r'^([0-9a-f]+) \S (\w+)$', nm, re.M)}
    with IMAGE.open('rb') as f:
        prefix = f.read(disk); f.seek(disk+512); gpt = f.read(92)
        f.seek(disk+512*struct.unpack_from('<Q', gpt, 72)[0]+32); esp = struct.unpack('<Q', f.read(8))[0]*512
    check(meta['passive_board_receipt_sha256'] == BOARD_SHA and sha(prefix) == meta['prefix_sha256'] == board['layout']['prefix_sha256'] == PREFIX_SHA
          and prefix[:8] == b'ANDROID!' and struct.unpack_from('<I', prefix, 36)[0] == page == 2048 and disk == 968704
          and gpt[:8] == b'EFI PART' and esp == meta['gpt_edges']['esp_start_byte'] == 1048576, 'firmware/GPT boundary')
    dec = script(TRI/'gpu-acpi-providers/check.py', 'ce6a5484685edaf1f36688f96fd11c4298de6b5f16962f1b1900e1c250541469')
    digest(dec['IASL'], '07f0c8166ff1a65f3d11484fc7597dd6f24a22befe77f1bde81d871367a08327')
    dsdt = pinned(BOARD/'dsdt-1cpu.aml', DSDT_SHA); ssdt = pinned(BOARD/'gpu.aml', SSDT_SHA)
    publisher = pinned(BOARD/'passive-acpi.c', board['generated_c_sha256'])
    check(b'memcpy(tables->dsdt.aml, cpu_aml' in publisher and b'tables->rsdt.entry[3] = nomap_to_sysmem(tables->gpu_table);' in publisher, 'actual publisher')
    pieces = {}; loc = {}
    for label, sym, ref in [('aml_body','cpu_aml',dsdt[36:]), ('gpu_ssdt','gpu_ssdt',ssdt)]:
        off = page + symbols[sym] - symbols['_start']; data = prefix[off:off+len(ref)]
        check(data == ref and prefix.count(data) == 1 and off == board['linked'][label]['image_offset'] and
              hex(symbols[sym]) == meta['tables']['linked_va'][sym], 'image bytes at '+sym)
        pieces[sym] = data; loc[sym] = dict(file_offset=off, bytes=len(data), sha256=sha(data))
    d = dec['decode']('DSDT', dsdt[:36]+pieces['cpu_aml'], work)
    g = dec['decode']('SSDT', pieces['gpu_ssdt'], work); aud = d['AUD0']
    check(list(d)==['CPU0','SDC3','MTCH','AUD0'] and list(g)==['G20A'] and
          (aud['path'], aud['hid'], aud['uid'], aud['sta'], aud['cca'], aud['level_high_exclusive_gsi']) ==
          (r'\_SB.AUD0','MOCH0002',0,15,0,[136]) and aud['names']==['_HID','_UID','_STA','_CCA','_CRS'], 'AUD0 namespace')
    table = [(int(b,16),int(n,16)) for b,n in aud['fixed_rw_base_length']]
    # Verify the binary ResourceTemplate order too: one consumed byte sequence, ending at the EndTag.
    wire = b''.join(struct.pack('<BHBI I',0x86,9,1,b,n) for b,n in table) + struct.pack('<BHBBI',0x89,6,1,1,136) + b'\x79\0'
    check(len(table)==len(SLOTS) and table[0]==(0x60006000,0x500) and pieces['cpu_aml'].endswith(wire) and
          pieces['cpu_aml'].count(wire)==1 and ('CARS','SystemMemory','0x600061bc','0x4') in map(tuple,d['SDC3']['operation_regions']), 'full ordered AUD0 template')
    # Reopen the WIM on the FAT partition, not an adjacent unpacked package. Only two members leave the WIM (in memory).
    dep = ROOT/'.deps/windows-tools'; wusr = dep/'wimlib-noble-1.14.4/sysroot/usr'
    env = dict(os.environ, LC_ALL='C', MTOOLSRC=os.devnull, LD_LIBRARY_PATH=str(wusr/'lib/x86_64-linux-gnu'))
    with os.fdopen(os.memfd_create('menu9-wim'), 'w+b') as w:
        subprocess.run([dep/'sysroot/usr/bin/mcopy','-i',str(IMAGE)+'@@'+str(disk+esp),'::/sources/boot.wim','-'],
                       env=env, stdout=w, stderr=subprocess.PIPE, check=True)
        w.seek(0); check(hashlib.file_digest(w,'sha256').hexdigest()==WIM_SHA==meta['wim_sha256'], 'packed WIM bytes')
        # One uncompressed XML resource in this pinned WIM header; do not create an on-disk WIM for a pathname-only reader.
        w.seek(0); header = w.read(128); size_flags, off, size = struct.unpack_from('<3Q',header,72)
        check(header[:8]==b'MSWIM\0\0\0' and struct.unpack_from('<I',header,120)[0]==1 and
              size_flags & ((1<<56)-1)==size and 0 < size < 1<<20 and off+size <= meta['wim_bytes'], 'WIM header/XML resource')
        w.seek(off); xml = ET.fromstring(w.read(size)); images = xml.findall('IMAGE')
        check(len(images)==1 and images[0].get('INDEX')=='1' and images[0].findtext('WINDOWS/ARCH')=='5' and
              images[0].findtext('WINDOWS/VERSION/BUILD')=='15035', 'WIM ARM15035 index 1')
        pkg = {}
        for ext, wanted in [('sys', FIELD_SHA),('inf', INF_SHA)]:
            name = 'Drivers/Audio/MochaAud.'+ext
            pkg[ext]=subprocess.run(['/usr/bin/7z','x','-twim','-so',f'/proc/self/fd/{w.fileno()}','MochaTriad/'+name],
                                    pass_fds=(w.fileno(),), capture_output=True, check=True).stdout
            check(sha(pkg[ext])==meta['wim_delta']['unchanged_payload_sha256'][name]==wanted, name)
    inf = pkg['inf'].decode('utf-16').splitlines(); check('[Mocha.NTarm.10.0...15035]' in inf and
          [l for l in inf if l.startswith('%Device%=')]==['%Device%=Render,'+model] and
          r'ServiceBinary=%12%\MochaAud.sys' in inf and 'AddService=MochaAud,0x00000002,Render.Service' in inf, 'audio INF')
    fw = dict(image=rel(IMAGE), image_sha256=IMAGE_SHA, media_receipt_sha256=MEDIA_SHA, board_receipt_sha256=BOARD_SHA,
              firmware_prefix_sha256=PREFIX_SHA, embedded_aml=loc, reconstructed_dsdt_sha256=DSDT_SHA,
              dsdt_header_source=rel(BOARD/'dsdt-1cpu.aml'), namespace=list(d)+list(g),
              AUD0=aud, ordered_slots=SLOTS, crs_descriptors='13 Memory32Fixed(ReadWrite), then one ResourceConsumer Level ActiveHigh Exclusive GSI 136',
              SDC3_operation_regions=d['SDC3']['operation_regions'], G20A_crs=g['G20A']['fixed_rw_base_length'], G20A_gsi=g['G20A']['level_high_exclusive_gsi'],
              wim_index=1, wim_sha256=WIM_SHA, wim_members={ext:'/MochaTriad/Drivers/Audio/MochaAud.'+ext for ext in pkg},
              inf_sha256=INF_SHA, inf_model=model, inf_section='Mocha.NTarm.10.0...15035', service='MochaAud',
              photo_receipt_sha256=PHOTO_SHA, photo_instance=obs['instance'], photo_problem_before_after=[0,0], photo_endpoint='not-present',
              observation='Host pins are not tablet measurements. Photo did not capture raw/translated lists, loaded module bytes, or pin opening.')
    return fw, table, pkg['sys']


def source_contract(raw, table):
    pair=json.loads(pinned(HIST/'pair.json',PAIR_SHA)); control=pair['control']; cur=json.loads(pinned(CUR/'build.json',CUR_BUILD_SHA))
    check(control['field_sha256']==sha(raw)==FIELD_SHA and control['unsigned_byte_identical'] and control['all_section_metadata_and_bytes_equal'] and
          cur['sys_sha256']==CUR_SHA and pair['target']==cur['target']=='ARMNT 15035', 'driver lineage')
    original=pinned(HIST/'control/MochaAud.sys', control['rebuilt_sha256'])
    check(all(sha(raw[s['raw_offset']:s['raw_offset']+s['raw_bytes']])==s['raw_sha256'] and
              raw[s['raw_offset']:s['raw_offset']+s['raw_bytes']]==original[s['raw_offset']:s['raw_offset']+s['raw_bytes']] for s in control['sections']), 'shipped/control PE sections')
    archive=ROOT/pair['host_inputs']; digest(archive,pair['host_inputs_sha256'])
    names=['audio-speaker/board.c','audio-speaker/mocha_speaker.h','audio-windows/adapter.cpp','audio-speaker/tegra.c']
    old={}; now={}
    with ZipFile(archive) as z:
        for name in names:
            member='source/'+name; check(z.namelist().count(member)==1, member)
            b=z.read(member); check(sha(b)==pair['historical_sources'][name],member); old[name]=b.decode()
            now[name]=pinned(ROOT/name,cur['sources'][name]['sha256']).decode()
    board, header, adapter, tegra=names
    def material(src):
        a=src.index('static const struct { ULONG base, bytes; } resources[RegionCount]'); b=src.index('\n}',src.index('static NTSTATUS MapResources',a))+2
        return src[a:b]
    body=material(old[board]); check(body==material(now[board]) and old[board]!=now[board] and old[adapter]==now[adapter] and old[tegra]==now[tegra], 'source revision split')
    check([(int(a,0),int(b,0)) for a,b in re.findall(r'\{(0x[\da-f]+),(0x[\da-f]+|\d+)\}',body)]==table, 'C table versus AML')
    for s in (old,now):
        enum=re.search(r'enum MOCHA_REGION\s*\{([^}]+)\}',s[header]).group(1)
        check([n.strip() for n in enum.split(',')]==SLOTS+['RegionCount'], 'region order')
        for text in ('PcInitializeAdapterDriver(driver, path, AddDevice)', 'PcAddAdapterDevice(driver, pdo, StartDevice',
                     'MochaBoardOpen(fdo, resources->UntranslatedList(), resources->TranslatedList(), &hardware)',
                     'IRP_MN_STOP_DEVICE || minor == IRP_MN_SURPRISE_REMOVAL || minor == IRP_MN_REMOVE_DEVICE', 'return PcDispatchIrp(fdo, irp)'):
            check(text in s[adapter],text)
        for text in ('status=MapResources(b,raw,translated);', 'IoGetDmaAdapter(pdo,', 'connection.Version=CONNECT_LINE_BASED',
                     'IoConnectInterruptEx(&connection)', 'fail:\n    MochaBoardClose(b)',
                     'MmUnmapIoSpace(b->regs[i],i==Car ? b->carBytes : resources[i].bytes)', '#define TX_FIFO_BUS 0x7030000cu'):
            check(text in s[board],text)
        check('if (b->carBytes>=0x560 && ((Reg(b,Car,0x55c)' in s[tegra], 'optional SPARE guard')
    mappings = [(HIST/'control/MochaAud.map',control['map_sha256']), (CUR/'MochaAud.map',cur['map_sha256'])]
    return dict(historical_source_archive=rel(archive), historical_archive_sha256=pair['host_inputs_sha256'],
                field_build_pair_sha256=PAIR_SHA, current_control_build_sha256=CUR_BUILD_SHA,
                historical_board_sha256=pair['historical_sources'][board], current_board_sha256=cur['sources'][board]['sha256'],
                exact_resource_table_and_parser_source_sha256=sha(body.encode()),
                pnp=['DriverEntry -> PcInitializeAdapterDriver(AddDevice)', 'AddDevice -> PcAddAdapterDevice(StartDevice)',
                     'StartDevice checks IResourceList then MochaBoardOpen(UntranslatedList(), TranslatedList()) before topology/WaveRT registration',
                     'MochaBoardOpen -> MapResources; subsequent PDO-based DMA/line-interrupt setup was not replayed',
                     'Stop/surprise/remove disconnect; board fail/close releases each acquired extent; no cleanup kernel calls replayed'],
                mapping='Only MmMapIoSpace(paired translated Start, selected length, MmNonCached); raw 64-bit Start is a slot identity, not a literal CPU mapping. TX_FIFO_BUS is an APBDMA peripheral bus address.'), mappings, pinned(CUR/'unsigned/MochaAud.sys', CUR_SHA)


def hole_sets(table):
    # Project the named vendor words, not another RAM image's AML, onto this image's independently decoded grant.
    c=json.loads(pinned(TRI/'gpu-controller-claims/receipt.json','8c3910afadc8ece9a5c2c9198e2e3af6176fa2ae5fe76c9a45c3abdc0621401b'))
    cl=script(TRI/'gpu-i2c5-handoff/binding.py','31fdfa8ee8b2f03583da97a7b13037782d28e16d81d5a4e41f7d28f99d546e5b')
    base,n=table[0]; v=cl['clocks'](47,[(hex(base),hex(n))]); i2c={k:int(x,16)-base for k,x in v['all_seven_four_byte_words_inside_AUD0'].items()}
    gpu=sorted(c['native']['car_words'].values()); check(c['native']['car_base']==base and gpu==list(range(0x280,0x298,4)), 'GPU CAR offsets')
    touch,=[r for r in c['projections']['CAR']['byte_overlaps'] if r['source']=='touch.CAR']; lo,hi=[int(x,16)-base for x in touch['intersection']]
    check((lo,hi)==(0x358,0x3c8) and touch['kind']=='EFI conditional runtime mapping request', 'touch map scope')
    iwords=sorted((o,o+4) for o in i2c.values()); groups={'gpu_six':[(gpu[0],gpu[-1]+4)], 'i2c5_seven':iwords,
             'gpu_plus_i2c5':iwords+[(gpu[0],gpu[-1]+4)], 'sd_opregion':[(0x1bc,0x1c0)], 'touch_conditional_map':[(lo,hi)]}
    groups.update({'i2c5_'+k:[(v,v+4)] for k,v in i2c.items()})
    return groups, dict(gpu_word_offsets=[hex(o) for o in gpu], i2c5_word_offsets={k:hex(v) for k,v in i2c.items()},
          gpu_reference=rel(TRI/'gpu-controller-claims/receipt.json'), i2c5_source=v['source'], i2c5_source_sha256=v['sha256'],
          note='The SDC3 SystemMemory OpRegion and conditional EFI touch request are not Windows PnP grants. Only byte ranges are compared; same-page mappings are not physical isolation.')


def mem(base, n):
    return struct.pack('<BBHQI', 3, 1, 0, base, n)


def irq(vector, flags=0, level=5):
    return struct.pack('<BBHIII', 2, 1, flags, level, vector, 1)


def cm(descriptors, full=1):
    # 32-bit CM_RESOURCE_LIST with 16-byte partial descriptors; fully sized even for negative controls.
    head=struct.pack('<IIHHI',0,0,1,1,len(descriptors))
    return struct.pack('<I',full)+(head+b''.join(descriptors))*full


def segments(n, holes):
    result=[]; p=0
    for a,b in sorted(holes):
        check(p<=a<b<=n and a%4==b%4==0, 'unrepresentable test interval')
        if a>p: result.append((p,a-p))
        p=b
    if p<n: result.append((p,n-p))
    check(sum(s for _,s in result)+sum(b-a for a,b in holes)==n, 'segment accounting')
    return result


def fixtures(table, holes):
    base,n=table[0]; slots=list(range(len(table))); trans=[0x24000000+0x2000*i for i in slots]
    rr=[mem(b,s) for b,s in table]+[irq(136,level=136)]; tt=[mem(b,s) for b,(_,s) in zip(trans,table)]+[irq(0x6a)]
    cases={}
    def add(name, r=rr, t=tt, *, ids=slots, rc=0, car=n, p0=None, info=None, rf=1, tf=1, failed=None, null=None):
        phys=trans.copy()
        if p0 is not None: phys[0]=p0
        want=[(i,phys[i],car if i==0 else table[i][1]) for i in ids]
        cases[name]=dict(raw=None if null=='raw' else cm(r,rf), translated=None if null=='translated' else cm(t,tf),
                         calls=want, rc=rc, car=car, failed=failed, inputs=info or {})
    def change(rows,i,new): return rows[:i]+[new]+rows[i+1:]
    add('menu9_layout',info={'synthetic_translated_irq_vector':106})
    add('reverse_paired',rr[::-1],tt[::-1],ids=slots[::-1]); add('translated_car_above_4GiB',t=change(tt,0,mem(0x124000000,n)),p0=0x124000000)
    extr=mem(0x6000a000,16); ext=mem(0x26000000,16)
    add('extra_unknown_memory',[extr]+rr,[ext]+tt)
    for label,a,b,mapped in [('both_55f',0x55f,0x55f,n),('raw_55f_translated_560',0x55f,0x560,n),
                             ('raw_560_translated_55f',0x560,0x55f,n),('both_560',0x560,0x560,0x560),('both_larger',0x800,0x900,0x560)]:
        add(label,change(rr,0,mem(base,a)),change(tt,0,mem(trans[0],b)),car=mapped,info={'raw_car_bytes':a,'translated_car_bytes':b})
    add('noncar_oversize_clamped',change(rr,1,mem(table[1][0],0x100)),change(tt,1,mem(trans[1],0x80)))
    for which in ['raw','translated']:
        a,b=(n-1,n) if which=='raw' else (n,n-1)
        add(which+'_car_one_short',change(rr,0,mem(base,a)),change(tt,0,mem(trans[0],b)),ids=[],rc=CONFIG,car=0)
        add(which+'_full_count_2',rf=2 if which=='raw' else 1,tf=2 if which=='translated' else 1,ids=[],rc=CONFIG,car=0)
        add(which+'_null',null=which,ids=[],rc=CONFIG,car=0)
    add('partial_counts_differ',rr,tt+[ext],ids=[],rc=CONFIG,car=0)
    for key, moved in [('raw_car_relocated',base+0x1000),('raw_car_same_low32_wrong_high32',base+(1<<32))]:
        add(key,change(rr,0,mem(moved,n)),tt,ids=slots[1:],rc=CONFIG,car=0,info={'raw_car_start':hex(moved)})
    add('wrong_translated_memory_type',rr,change(tt,0,irq(0x6a)),ids=[],rc=CONFIG,car=0)
    add('noncar_raw_short',change(rr,1,mem(table[1][0],3)),tt,ids=[0],rc=CONFIG)
    add('noncar_translated_short',rr,change(tt,1,mem(trans[1],3)),ids=[0],rc=CONFIG)
    add('missing_car',rr[1:],tt[1:],ids=slots[1:],rc=CONFIG,car=0)
    add('missing_last_slot',rr[:-2]+rr[-1:],tt[:-2]+tt[-1:],ids=slots[:-1],rc=CONFIG)
    add('duplicate_car',rr[:1]+rr,tt[:1]+tt,ids=[0],rc=CONFIG)
    add('missing_irq',rr[:-1],tt[:-1],rc=CONFIG); add('duplicate_irq',rr+rr[-1:],tt+tt[-1:],rc=CONFIG)
    add('wrong_raw_irq_vector',rr[:-1]+[irq(135)],tt,rc=CONFIG)
    add('wrong_translated_irq_type',rr,tt[:-1]+[ext],rc=CONFIG)
    for flags in (1,2): add('translated_irq_'+('latched' if flags==1 else 'message'),rr,tt[:-1]+[irq(0x6a,flags)],rc=CONFIG)
    add('modeled_map_failure_second_slot',ids=[0,1],failed=1,rc=NOMEM)
    for key,gaps in list(holes.items())+[('adjacent_no_hole',[])]:
        pieces=segments(n,gaps) if gaps else [(0,0x280),(0x280,n-0x280)]
        raw=[mem(base+o,s) for o,s in pieces]+rr[1:]; tr=[mem(trans[0]+o,s) for o,s in pieces]+tt[1:]
        info={'removed_offsets_half_open':[[hex(a),hex(b)] for a,b in sorted(gaps)],
              'car_raw_base_length':[[hex(base+o),hex(s)] for o,s in pieces]}
        add('split_'+key,raw,tr,ids=[],rc=CONFIG,car=0,info=info)
        if key=='gpu_six': add('split_gpu_six_reordered',raw[::-1],tr[::-1],ids=slots[:0:-1],rc=CONFIG,car=0,info=info)
    return cases


def replay_case(image, entry, case):
    # Only this Thumb function can execute. No host/device pointers, translated addresses, or returned VA tags are mapped.
    u=image.machine(); board=0x1000000; rp=board+0x2000; tp=rp+0x2000; stack=tp+0x2000
    for at in (board,stack): u.mem_map(at,4096,UC_PROT_READ|UC_PROT_WRITE)
    for at,key in [(rp,'raw'),(tp,'translated')]:
        if case[key] is not None:
            check(len(case[key])<4096,'oversized case')
            u.mem_map(at,4096,UC_PROT_READ); u.mem_write(at,case[key])
    regs=(UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3)
    for reg,val in zip(regs,[board,rp if case['raw'] is not None else 0,tp if case['translated'] is not None else 0]): u.reg_write(reg,val)
    u.reg_write(UC_ARM_REG_SP,stack+4096); u.reg_write(UC_ARM_REG_LR,image.base|1)
    import_word,=image.words(image.base+0x6074,1); calls=[]; stored=[0]*13; last=None; rejected=None
    def step(cpu,addr,size,_):
        nonlocal last,rejected
        off=addr-image.base-entry; check(0<=off<=0x106,'left MapResources')
        if off==0x104: rejected=last
        if off==0xca:
            lo,hi,count,cache=(cpu.reg_read(reg) for reg in regs); phys=(hi<<32)|lo
            attempted=len(calls); check(attempted<len(case['calls']),'unexpected extra mapping request')
            slot,expected,size_expected=case['calls'][attempted]
            check((phys,count,cache,cpu.reg_read(UC_ARM_REG_R4))==(expected,size_expected,0,import_word),'unexpected MmMapIoSpace arguments')
            result=0 if attempted==case['failed'] else 0x31000000+slot*0x1000
            stored[slot]=result; calls.append((slot,phys,count)); cont=(addr+size)|1
            cpu.reg_write(UC_ARM_REG_R0,result); cpu.reg_write(UC_ARM_REG_LR,cont); cpu.reg_write(UC_ARM_REG_PC,cont)
        last=off
    u.hook_add(UC_HOOK_CODE,step); u.emu_start((image.base+entry)|1,image.base,count=16000)
    status=u.reg_read(UC_ARM_REG_R0); car,=struct.unpack('<I',u.mem_read(board+0xe0,4))
    check(u.reg_read(UC_ARM_REG_PC)==image.base and calls==case['calls'] and status==case['rc'] and car==case['car'] and
          tuple(stored)==struct.unpack('<13I',u.mem_read(board,52)) and (rejected is not None)==(status==CONFIG),'unexpected return or board state')
    return dict(ntstatus=f'0x{status:08x}', attempted_maps=len(calls), retained_slots_on_parser_return=[SLOTS[i] for i,s in enumerate(stored) if s],
                car_bytes=car, config_branch_offset=hex(rejected) if rejected is not None else None,
                map_trace_sha256=sha(b''.join(struct.pack('<IQI',*c) for c in calls)), **case['inputs'])


def binary(blob, map_spec, table, cases, image_class):
    path,pin=map_spec; text=pinned(path,pin).decode(); image=image_class(blob)
    try:
        syms={n:int(addr,16)-image.base for n,addr in re.findall(r'^\s*[\da-f]+:[\da-f]+\s+(\S+)\s+([\da-f]{8})\s+(?:f\s+)?(?:board|adapter)\.obj\s*$', text, re.M|re.I)}
        entry=syms['MapResources']; start,=[v for n,v in syms.items() if n.startswith('?StartDevice@@')]; op=syms['MochaBoardOpen']
        c=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_THUMB); c.detail=True
        def ins(rva): return next(c.disasm(image.image[rva:rva+4],rva,count=1))
        for site,target in [(start+0x4a,op),(op+0x8e,entry)]:
            i=ins(site); check(i.mnemonic=='bl' and i.operands[0].imm==target,'StartDevice/BoardOpen/MapResources link')
        code=image.checked_rva(image.base+entry,0x11c,executable=True); body=sha(image.image[code:code+0x11c]); check(body==PARSE_SHA,'linked parser and literal pool')
        tab=syms['resources']; words=image.words(image.base+tab,26); imports=[(d.dll.lower(),i.name,i.address-image.base) for d in image.pe.DIRECTORY_ENTRY_IMPORT for i in d.imports]
        i=ins(entry+0xca); check((i.mnemonic,i.op_str)==('blx','r4') and image.words(image.base+entry+0x114,2)==(image.base+tab,image.base+0x6074) and
              [r for d,n,r in imports if (d,n)==(b'ntoskrnl.exe',b'MmMapIoSpace')]==[0x6074] and list(zip(words[::2],words[1::2]))==table,'resource table/IAT')
        full={}
        for label,case in cases.items():
            try: full[label]=replay_case(image,entry,case)
            except Exception as e: raise ValueError(f'{path.parent.name} MapResources case {label}: {e}') from e
        return dict(sys_sha256=sha(blob), map=rel(path), map_sha256=pin, start_device_rva=hex(start), board_open_rva=hex(op),
                    board_open_call_rva=hex(op+0x8e), map_resources_rva=hex(entry), map_call_rva=hex(entry+0xca),
                    map_iat_rva='0x6074', resource_table_rva=hex(tab), function_and_literal_bytes=0x11c,
                    function_and_literal_sha256=body, completed_cases=len(full)),full
    finally:
        image.pe.close()


def measure(workdir: Path) -> dict:
    """Remeasure the frozen menu reference and both linked parsers. Leave the caller's scratch directory unchanged."""
    with TemporaryDirectory(dir=workdir,prefix='aud0-aml-') as scratch:
        firmware,table,field=menu(Path(scratch))
    source,maps,current=source_contract(field,table); holes,other=hole_sets(table); cases=fixtures(table,holes)
    helper=script(TRI/'audio-contract/replay.py','3e154a2bc55521819914ad63043a623ca46087e5ae213c798f014cf0f85c096d')['DriverImage']
    shipped,a=binary(field,maps[0],table,cases,helper); present,b=binary(current,maps[1],table,cases,helper)
    check(a==b and all(a['split_'+k]['ntstatus']=='0xc0000182' for k in holes),'field/current case divergence')
    return dict(schema='mocha-menu9-aud0-resources-v1', firmware=firmware, source=source, overlap_projections=other,
                programs={'menu9_WIM':shipped,'current_source_frozen_unsigned_control':present},
                parser_contract='Exactly one raw and one translated full list, equal partial counts. Memory slot by exact 64-bit raw base, paired by index, both lengths >= minimum. Unknown memory ignored; duplicate/missing slots rejected. No summation. Requires one raw IRQ vector 136 paired with interrupt type and neither latched nor message flags; does not compare translated vector to 136. Reorder both lists together.',
                default_modeled_maps=[dict(slot=SLOTS[i],translated_start=hex(t),bytes=n) for i,t,n in cases['menu9_layout']['calls']],
                replay_cases=a, cases_per_program=len(a), field_and_current_case_results_equal=True,
                conclusion='Changing only _CRS to remove the GPU or I2C5 words cannot work with either parser. A disjoint GPU slice would require changed audio mapping, accessors and release logic plus revised AML. I2C5 has exact shared words, not just a grant overlap; separating byte ranges alone cannot preserve those accesses. A common owner would also require a new consumer contract and coordinated lifetime.',
                scope='Host image declarations and offline ARMNT MapResources only. Synthetic complete lists, opaque return tags, no board start, MMIO, IRQ, DMA, driver load, trust decision, live resource assignment, or physical activity. No assertion that the tablet bound either file.')


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--json',action='store_true',help='print full deterministic measurement'); args=p.parse_args()
    with TemporaryDirectory(prefix='aud0-resource-test-') as d: measured=measure(Path(d))
    if args.json: print(json.dumps(measured,sort_keys=True,indent=2))
    else: print(f"PASS: actual menu-9 image AML and WIM; 13 raw/translated slots + GSI 136; {measured['cases_per_program']} MapResources cases per linked ARMNT program (2), including disjoint holes. No device or driver loaded.")


if __name__=='__main__':
    main()

