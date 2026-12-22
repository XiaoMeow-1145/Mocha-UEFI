#!/usr/bin/python3
"""Inspect real 15035 package indexes, INF payloads and service records. No device or VM."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import runpy
import sys
import tempfile
from xml.etree import ElementTree

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / 'windows-desktop/touch-pe'))
from media import copy_wim, fat_volume
from deploy_media import hive_node, hive_value, hivex_module, run

helpers = runpy.run_path(str(ROOT / 'gpu-r6/board/audit_media.py'))
sha, text_inf, PE = (helpers[k] for k in ('sha', 'text_inf', 'PE'))
DESKTOP = helpers['MEDIA']['enterprise']
IMAGE = ROOT / 'build/windows-triad-r7/ram-passive-audio-host-path-1/mocha-triad-passive-audio-host-path-1.img'
PINS = {'desktop': '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178',
        'menu9': 'd3ca4c7af415573f369c5ce79a41445f9c27bae18b488e8f6df982f0321ffaa3',
        'image': 'b2718f1448a46bf01949e75b8da5839b7f30e4e216a8eee24540e89e1fb86931',
        'field': '040ba3f378f66538b81cb81a971aa7a99a3e7d06dbc04969829b8c3da0951a89'}
REPO = '/windows/system32/driverstore/filerepository/'
DB = 'DriverDatabase\\'
ACPI = 'ACPI\\'
POSITIVE = {ACPI+'NVDA0112': ('sdbus.inf','SDHostNVidia','sdbus'),
            ACPI+'NVDA0212': ('sdbus.inf','SDHostNVidiaT40','sdbus'),
            ACPI+'NVD_USBEHCI': ('usbport.inf','EHCI_SOC.Dev.NT','usbehci'),
            ACPI+'PNP0C50': ('hidi2c.inf','hidi2c_Device.NT','hidi2c'),
            'TEGRA2_SOC': ('hal.inf','ACPI_ARM_HAL',None),
            r'ROOT\BASICDISPLAY': ('basicdisplay.inf','MSBDD_Fallback','BasicDisplay'),
            r'ROOT\BASICRENDER': ('basicrender.inf','BasicRender','BasicRender')}
BOARD = [ACPI+'MOCH0016', ACPI+'VEN_MOCH&DEV_0016','*MOCH0016','MOCH0016',
         ACPI+'MOCH0002', ACPI+'MCHA0001',r'ROOT\MCHA0001']
DONOR = [ACPI+s for s in ('NVD_I2C','NVDA0101','NVDA0120','NVDAF241','NVDA0105')]
GENERIC = ACPI+'CLS_0003&SUBCLS_0000'
AUDIO_ENDPOINT = r'MMDEVAPI\AudioEndpoints'
SVC = ['SpbCx','AcpiEx','hidi2c','sdbus','usbehci','BasicDisplay','BasicRender']
DONOR_SVC = {'tegrai2c':'tegrai2c.sys','nvpep':'nvpep.sys','NVidiaPmu':'pmu.sys','nvlddmkm':'nvlddmkm.sys'}
TOKENS = ('MOCH0016','GK20A','Tegra124','Tegra K1','TPS65913','Palmas','SMPS45','vdd_gpu',
          'tegrai2c','nvpep','NVidiaPmu','nvlddmkm','NVD_I2C','NVDA0101','NVDA0120','NVDAF241','NVDA0105','SpbCx')
TERMS = re.compile('|'.join(re.escape(t) for t in TOKENS), re.I)


def need(test, message):
    if not test:
        raise ValueError(message)


def same(actual, expected, label):
    need(actual == expected, f'{label}: {actual!r} != {expected!r}')


def val(h, key, name):
    raw = hive_value(h, key, name)
    if isinstance(raw, bytes):  # Only REG_MULTI_SZ is expected for the queried byte-valued fields.
        n = hive_node(h, key)
        v, = (v for v in h.node_values(n) if h.value_key(v).casefold() == name.casefold())
        same(h.value_value(v)[0], 7, name+' type')
        return raw.decode('utf-16le').rstrip('\0').split('\0')
    return raw


def packages(h):
    root = hive_node(h, DB+'DriverPackages')
    return sorted(h.node_name(n) for n in h.node_children(root))


def resolve(h, dirs, model):
    key = hive_node(h, DB+'DeviceIds\\'+model)
    out = []
    for value in h.node_values(key) if key else []:
        inf = h.value_key(value)
        found = [p for p in dirs if p.lower().startswith(inf.lower()+'_')]
        same(len(found), 1, 'index value must identify an unambiguous staged package: '+inf)
        pn = found[0]; base = DB+'DriverPackages\\'+pn
        desc = base+'\\Descriptors\\'+model
        cfg = val(h, desc, 'Configuration')
        description = val(h, desc, 'Description')
        human = val(h, base+'\\Strings', description.strip('%')) if description else None
        svc = val(h, base+'\\Configurations\\'+cfg, 'Service') if cfg else None
        out.append({'inf': inf, 'package': pn, 'configuration': cfg, 'service': svc, 'description': human})
    return out


def loose_package(inf, get, listed):
    # The two separately shipped INFs each have a single manufacturer / NTarm decoration.
    sections = {}; section = ''
    for line in text_inf(get(inf).read_bytes()).splitlines():
        line = line.split(';', 1)[0].strip()
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1].casefold(); sections.setdefault(section, [])
        elif '=' in line:
            k,v = line.split('=', 1); sections[section].append((k.strip().casefold(), v.strip()))
    def one(sec, key):
        values = [v for k,v in sections[sec.casefold()] if k == key.casefold()]
        same(len(values), 1, sec+'/'+key); return values[0]
    (_, manufacturer), = sections['manufacturer']
    base,arch = manufacturer.split(','); same(arch, 'NTarm.10.0...15035', 'board decoration')
    rows = []
    for _,value in sections[(base+'.'+arch).casefold()]:
        install,model = value.split(','); model = model.strip().upper()
        svc,flags,service_section = one(install+'.NT.Services','AddService').split(',')
        need(int(flags,0) & 2, 'not the associated service')
        binary = one(service_section,'ServiceBinary'); need(binary.lower().startswith('%12%\\'), 'board binary path')
        syspath = str(PurePosixPath(inf).parent / binary[5:].lower())
        need(syspath in listed, 'board SYS not packaged: '+syspath)
        rows.append({'model':model,'install':install,'service':svc,'sys':listed[syspath],
                     'sha256':sha(get(syspath))})
    return {'class':one('Version','Class'),'sha256':sha(get(inf)),'rows':rows}


def audit(label, wim, scratch):
    same(sha(wim), PINS[label], label+' WIM hash')
    xml = ElementTree.fromstring(run('wimlib-imagex','info',wim,'--xml').stdout)
    image, = xml.findall('IMAGE'); same((image.get('INDEX'),image.findtext('WINDOWS/ARCH'),image.findtext('WINDOWS/VERSION/BUILD')),
                                        ('1','5','15035'),label+' index/arch/build')
    paths = {p.casefold():p for p in run('wimlib-imagex','dir',wim,1).stdout.decode().splitlines() if p.startswith('/')}
    infs = sorted(p for p in paths if p.startswith(REPO) and p.count('/') == 6 and p.endswith('.inf'))
    dirs = {PurePosixPath(p).parent.name for p in infs}
    loose = sorted(p for p in paths if not p.startswith('/windows/') and p.endswith('.inf'))
    same(loose, [] if label == 'desktop' else ['/mochatriad/drivers/audio/mochaaud.inf','/mochatriad/drivers/touch/mochatouchvhf.inf'],label+' loose INF inventory')
    utilities = ['/windows/system32/drivers/'+s+'.sys' for s in ('spbcx','acpiex','hidi2c')]
    targets = sorted(set(infs+loose+utilities+['/windows/system32/config/'+h for h in ('system','drivers')]+[str(PurePosixPath(p).with_suffix('.sys')) for p in loose]))
    workspace = scratch/label; workspace.mkdir(); manifest = workspace/'paths.txt'
    manifest.write_text('\n'.join(paths[p] for p in targets)+'\n')
    run('wimlib-imagex','extract',wim,1,'@'+str(manifest),'--dest-dir='+str(workspace),'--no-acls','--preserve-dir-structure')
    def get(p): return workspace/paths[p][1:]
    coverage = []; hits = {}
    for p in infs:
        f = get(p); coverage.append((p,sha(f)))
        tokens = sorted({v.casefold() for v in TERMS.findall(re.sub(r';[^\n]*','',text_inf(f.read_bytes())))})
        if tokens: hits[paths[p]] = tokens
    hives = {}; keys = {}; found = {}; counts = {}; hive_hashes = {}
    requested = list(POSITIVE)+BOARD+DONOR+[GENERIC,AUDIO_ENDPOINT]
    for n in ('SYSTEM','DRIVERS'):
        f = get('/windows/system32/config/'+n.lower()); h = hivex_module().Hivex(str(f))
        hives[n] = h; hive_hashes[n] = sha(f); keys[n] = packages(h); counts[n] = len(keys[n])
        for model in requested:
            found.setdefault(model,[]).extend(dict(hive=n,**v) for v in resolve(h,keys[n],model))
    combined = [p.casefold() for ns in keys.values() for p in ns]
    same((len(combined),len(set(combined)),set(combined)==dirs),(len(infs),len(infs),True),'both hives vs individual store directories')
    same((counts['SYSTEM'],counts['DRIVERS']), (118,206) if label=='desktop' else (89,90), 'package counts')
    for model,want in POSITIVE.items():
        row, = found[model]
        same((row['inf'],row['configuration'],row['service']),want,model)
    for model in BOARD+DONOR: same(found[model],[],model+' in staged store')
    same([(v['hive'],v['inf']) for v in found[AUDIO_ENDPOINT]],[('DRIVERS','audioendpoint.inf')],'second hive positive control')
    same([(v['hive'],v['inf']) for v in found[GENERIC]],[('DRIVERS','display.inf')] if label=='desktop' else [],'generic display class, not board HID')
    same(hits,{},'focused uncommented-INF token cross-check')
    h = hives['SYSTEM']; selected = {k:val(h,'Select',k) for k in ('Current','Default')}
    same(selected,{'Current':1,'Default':1},'control set'); base = 'ControlSet%03d\\Services\\'%selected['Current']
    def service(n):
        key = base+n
        return {v:val(h,key,v) for v in ('DisplayName','ImagePath','Type','Start','DependOnService')} if hive_node(h,key) else None
    services = {n:service(n) for n in SVC+list(DONOR_SVC)}
    b = services['SpbCx']; same((b['DisplayName'],b['Type'],b['Start'],b['DependOnService']),
            ('Simple Peripheral Bus Support Library',1,3,['acpiex']), 'target SPB library records')
    binaries = {}
    for p in utilities:
        f = get(p); same(PE(f).machine,0x1c4,'ARMNT '+p); binaries[paths[p]] = sha(f)
    donor_files = {s:[paths[p] for p in paths if PurePosixPath(p).name==name] for s,name in DONOR_SVC.items()}
    need(all(services[s] is None and donor_files[s]==[] for s in DONOR_SVC),'unexpected donor service or binary')
    staged = {paths[p]:loose_package(p,get,paths) for p in loose}
    ids = {r['model']:r['service'] for v in staged.values() for r in v['rows']}
    same(ids,{} if label=='desktop' else {ACPI+'MOCH0002':'MochaAud', ACPI+'MCHA0001':'MochaTouchVhf', r'ROOT\MCHA0001':'MochaTouchVhf'},'separate board models')
    return {'wim_sha256':PINS[label],'index':1,'name':image.findtext('NAME'),'arch':5,'build':15035,
            'hive_sha256':hive_hashes,'package_counts':counts,'store_infs':len(infs),
            'identical_set_of_package_directories':True,'store_inf_manifest_sha256':hashlib.sha256(json.dumps(coverage,separators=(',',':')).encode()).hexdigest(),
            'store_token_hits':hits,'exact_device_index_queries':found,'selected_control_set':selected,
            'service_records':services,'library_and_client_sys_sha256':binaries,'donor_filename_matches_anywhere':donor_files,'separately_packaged_board_infs':staged}


def measure():
    same(sha(IMAGE), PINS['image'], 'complete menu9 image')
    path = HERE.parent/'2026-12-03-passive-audio-trace.json'; same(sha(path),PINS['field'],'field receipt')
    f = json.loads(path.read_bytes())['gpu']
    same((f['target'],f['present_exact_nodes'],f['problem_code'],f['service'],f['inf'],f['allocated'],f['render_tested']),
         (ACPI+'MOCH0016',1,28,'missing','missing','none',False),'field observation')
    with tempfile.TemporaryDirectory() as d:
        scratch=Path(d); ram=scratch/'packaged.wim'; copy_wim(fat_volume(IMAGE,968704),ram)
        images={k:audit(k,w,scratch) for k,w in [('desktop',DESKTOP),('menu9',ram)]}
    return {'format':'mocha-target-provider-index-v1','desktop_path':str(DESKTOP.relative_to(ROOT)),
            'ram_image':str(IMAGE.relative_to(ROOT)),'ram_image_sha256':PINS['image'],'screened_inf_tokens':list(TOKENS),
            'images':images,'previous_field_gpu':f,'scope':'Unbooted exact local package indexes + files. No PnP run, resource grant, active provider, register or rendering observation.'}


def main():
    ap=argparse.ArgumentParser(description=__doc__); mode=ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--record-new',action='store_true'); mode.add_argument('--verify',action='store_true'); opt=ap.parse_args()
    data=measure(); path=HERE/'receipt.json'; text=json.dumps(data,indent=2)+'\n'
    if opt.record_new:
        with path.open('x',encoding='utf-8') as out: out.write(text)
    else: same(path.read_bytes()==text.encode(),True,'recomputed report matches receipt')
    print('Verified 324 desktop / 179 RAM packages, both indexes per image, known bindings, SPB library and two loose board packages. No targeting driver or board operation.')


if __name__=='__main__':
    main()
