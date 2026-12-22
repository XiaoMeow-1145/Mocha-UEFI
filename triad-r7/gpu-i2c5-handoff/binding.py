#!/usr/bin/python3
"""Static Mocha I2C5 match/ownership audit. No device, guest, package, or policy operations."""
import csv
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
import sys
from tempfile import TemporaryDirectory
from xml.etree import ElementTree

sys.dont_write_bytecode = True
import pefile

TRI = Path(__file__).resolve().parents[1]
ROOT = TRI.parent
DESKTOP = ROOT/'.deps/windows-media/15035-arm32/sources/install.wim'
FIELD = ROOT/'build/windows-triad-r7/ram-passive-cpu-mp-channel-1/mocha-triad-passive-cpu-mp-channel-1.img'
DESK_SHA = '527e6fa915058247ff3e3bf886dc74fff1132044e574a92fcf5b7463fca5b178'
IMAGE_SHA = '07d8a7bbfd6de3d1ec0172dac561866150d31f88289d7c2ffa73091859238f5b'
WIM_SHA = '7b0ca63fdc05a3a7f91bb403c755189a7085f9fd543aa84a05da69e5010241a9'
MAP_SHA = '01a64f7cc22893c37bb1166e4ce4b232f55030f4c1c4c111cc6536a2cb778038'
REPO = '/windows/system32/driverstore/filerepository/'
DB = 'DriverDatabase\\'
ACPI = 'ACPI\\'


def need(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(path, expected):
    need(path.is_file() and not path.is_symlink(), 'expected regular input: '+str(path))
    with path.open('rb') as f:
        need(hashlib.file_digest(f, 'sha256').hexdigest() == expected, 'input digest: '+str(path))


def script(path, digest):
    pin(path, digest)
    return runpy.run_path(str(path))


def clocks(clock, aud):
    file = ROOT/'.deps/mocha-touch-kernel-temp/arch/arm/mach-tegra/tegra12_clocks.c'
    digest = 'd1b34ea0df2bc1f2c97be1411226c6129c4218b9cf21db5dfeda509c67c47a51'
    pin(file, digest)
    source = file.read_text()
    def line(pattern):
        hits = [(i, m) for i, s in enumerate(source.splitlines(), 1) if (m := re.search(pattern, s))]
        need(len(hits) == 1, 'expected unique clock source: '+pattern); return hits[0]
    n, row = line(r'PERIPH_CLK\("i2c5",\s*"tegra12-i2c\.4",\s*"div-clk",\s*(\d+),\s*(0x[\da-f]+),')
    need(int(row[1]) == clock and 'u32 reg = c->u.periph.clk_num / 32;' in source and
         re.search(r'if \(reg < 3\)\s+reg = reg_L \+ \(reg \* offs\);', source) and
         '1 << (c->u.periph.clk_num % 32)' in source, 'I2C5 clock number or bank computation')
    lo, length = (int(x, 16) for x in aud[0]); bank = clock // 32
    words = {'divider_source': int(row[2], 16)}; anchors = {}
    for label, macro, symbol in [('reset', 'RST', 'RST_DEVICES'), ('clock', 'ENB', 'CLK_OUT_ENB')]:
        for suffix, op in [('', 'status'), ('_SET', 'set'), ('_CLR', 'clear')]:
            key = symbol+suffix+'_L'; nm = 'PERIPH_CLK_TO_'+macro+suffix+'_REG'
            a, m = line(r'^#define\s+'+key+r'\s+(0x[\da-fA-F]+)$')
            b, _ = line(r'^#define\s+'+nm+r'\(c\)')
            body = ' '.join(source.replace('\\\n', ' ').split())
            pattern = nm+r'\(c\) periph_clk_to_reg\(\(c\), '+key+r', \w+, \w+, (\d+)\)'
            stride = re.search(pattern, body); need(stride, 'bank stride for '+nm)
            words[label+'_'+op] = int(m[1], 16) + bank*int(stride[1]); anchors[label+'_'+op] = [a,b]
    need(words == dict(divider_source=0x128, reset_status=8, reset_set=0x308, reset_clear=0x30c,
                       clock_status=0x14, clock_set=0x328, clock_clear=0x32c), 'wrong CAR word projections')
    need((lo,length) == (0x60006000,0x500) and all(0 <= w <= length-4 for w in words.values()), 'not all seven words inside AUD0')
    dfll, _ = line(r'CLK_DUPLICATE\("i2c5", "tegra_cl_dvfs", "i2c"\)')
    return {'source':str(file.relative_to(ROOT)), 'sha256':digest, 'i2c5_source_line':n, 'DFLL_i2c_alias_line':dfll,
            'bank_formula_lines':[713,724], 'macro_lines':anchors, 'clock_reset_id':clock, 'bank':bank,
            'mask':hex(1 << (clock % 32)), 'AUD0_half_open':[hex(lo),hex(lo+length)],
            'all_seven_four_byte_words_inside_AUD0':{k:hex(lo+w) for k,w in words.items()}}


def board(work):
    packed = script(TRI/'cpu-mp-field/replay.py', '1b96a9cab36fd7b91e8f6786f23130128690bdd1e3a69f4cf99865b1df402891')
    p = packed['Packed'](FIELD, FIELD.with_name('firmware.nm'))
    need((p.digest,p.map_hash,p.disk_offset) == (IMAGE_SHA,MAP_SHA,972800), 'field image, symbols or partition offset')
    decoder = script(TRI/'gpu-acpi-providers/check.py', 'ce6a5484685edaf1f36688f96fd11c4298de6b5f16962f1b1900e1c250541469')
    pin(decoder['IASL'], '07f0c8166ff1a65f3d11484fc7597dd6f24a22befe77f1bde81d871367a08327')
    base = ROOT/'build/windows-triad-r7/passive-board/dsdt-1cpu.aml'
    pin(base,'ed1aa7b1f329c4bd16636b6cd4df8bb22220eb79ea17274b38e4237945e11aa5'); ref = base.read_bytes()
    slices, aml = {}, {}
    for sym, name, size, h in [('cpu_aml','dsdt_template_body',len(ref)-36,'47999f3005a47599580ae5afcf5abc3bb18267b4c42c26d887e06e2848900ea7'),
                                ('gpu_ssdt','gpu_ssdt',133,'b1eb27d826af58bc55201a698061c3aab806900ac4be76798ea5cf82a9c084fc')]:
        off = p.sym(sym)-p.base; raw = p.head[off:off+size]
        need(sha(raw) == h and p.head.count(raw) == 1, 'embedded '+name)
        slices[name] = raw; aml[name] = {'file_offset':hex(off+2048), 'length':size, 'sha256':h}
    need(slices['dsdt_template_body'] == ref[36:], 'runtime-built DSDT header vs embedded body')
    ns = decoder['tables'](slices, ref)  # consumes complete fixed _CRS descriptors; rejects unexpected AML/connection forms
    dtmod = script(TRI/'gpu-board-bindings/trees.py','7f8c2f0e7edc8be799dd9db642bca4ba0982bd43ae8bd9b6d52bb9a676e5a613')
    pin(dtmod['FDTGET'],'02067b9a02fa8408bacc412e0185c75623e6d63e6b000f106a3bc9adecd1cc81')
    pos = 2048+p.end-p.base
    with FIELD.open('rb') as stream:
        stream.seek(pos); dtb = stream.read(28861)
    need(struct.unpack('>II', dtb[:8]) == (0xd00dfeed,len(dtb)) and
         sha(dtb) == '319a56983e1e3a3f7d1847f199becb19c38a8e78bbfda9d8d620032c69949063', 'field DTB')
    dtfile = work/'firmware.dtb'; dtfile.write_bytes(dtb); t = dtmod['Tree'](dtfile)
    bus, = t.strings('/aliases', 'i2c0'); pm, = t.children(bus); child = bus+'/'+pm; df = '/clock@70110000'
    reg = t.cells(bus,'reg'); host_irq = t.cells(bus,'interrupts'); pm_irq = t.cells(child,'interrupts')
    clock = t.cells(bus,'clocks'); need(t.cells(dtmod['CAR'],'phandle') == clock[:1] and t.cells(bus,'resets') == clock == [3,47] and
        t.strings(df,'clock-names')[-1] == 'i2c' and t.cells(df,'clocks')[-2:] == clock and
        t.strings(df,'status') == ['disabled'] and t.cells(df,'reg')[4:6] == [0x70110100,256], 'DFLL shared clock')
    need((bus,pm,reg,host_irq,pm_irq,t.cells(child,'reg')) == ('/i2c@7000d000','tps65913@58',[0x7000d000,0x100],[0,53,4],[0,86,4],[0x58])
         and t.strings(child,'compatible') == ['ti,tps65913'] and t.strings(bus,'status') == ['okay'], 'field firmware identities')
    memory = [(name,int(b,16),int(n,16)) for name,d in ns.items() for b,n in d['fixed_rw_base_length']]
    ops = [(name+'.'+tag,int(b,16),int(n,16)) for name,d in ns.items() for tag,space,b,n in d['operation_regions'] if space == 'SystemMemory']
    lo, length = reg; gsis = [v for d in ns.values() for v in d['level_high_exclusive_gsi']]
    need(not any(b < lo+length and lo < b+n for _,b,n in memory+ops) and not {32+host_irq[1],32+pm_irq[1]}.intersection(gsis), 'new I2C5 resource in field AML')
    need(all('_CID' not in d['names'] for d in ns.values()) and ns['SDC3']['XCID_not_CID'] == '0x400dd041', 'field compatible-ID set')
    aud = ns['AUD0']['fixed_rw_base_length']; need(['0x7000c000','0x90'] in aud and ('SDC3.CARS',0x600061bc,4) in ops, 'audio I2C1 and SD operation region')
    return {'image':str(FIELD.relative_to(ROOT)), 'image_sha256':p.digest, 'map_sha256':p.map_hash, 'disk_offset':p.disk_offset,
            'dtb_file_offset':pos, 'dtb_sha256':sha(dtb), 'aml':aml, 'field_namespace':ns,
            'firmware_dt':{'host_path':bus, 'compatible':t.strings(bus,'compatible'), 'reg':reg, 'SPI_specifier':host_irq,
                'PMIC_path':child,'PMIC_compatible':t.strings(child,'compatible'),'PMIC_7bit_address':t.cells(child,'reg')[0],'PMIC_SPI_specifier':pm_irq,
                'DFLL_status':t.strings(df,'status')[0], 'DFLL_I2C_subregion':t.cells(df,'reg')[4:6],'shared_clock_specifier':clock},
            'ACPI_I2C5_mmio_or_opregion_matches':[], 'ACPI_GSI85_or_118_matches':[], 'ACPI_serial_bus_connections':0,
            'shared_CAR':clocks(clock[1],aud)}, aud


class Inf:
    """Small section-aware reader for these exact INF forms, not a SetupAPI implementation."""
    def __init__(self, raw):
        self.raw, self.sections = raw, {}; sec = None
        text = raw.decode('utf-16' if raw[:2] == b'\xff\xfe' else 'cp1252')
        for i,line in enumerate(text.splitlines(),1):
            line = line.partition(';')[0].strip()
            if line.startswith('[') and line.endswith(']'):
                sec = line[1:-1].lower(); self.sections.setdefault(sec,[])
            elif sec is not None and '=' in line:
                k,v = line.split('=',1); self.sections[sec].append((i,k.strip(),v.strip()))
        self.strings = {k.lower():v.strip('"') for _,k,v in self.sections.get('strings',[])}

    def item(self, sec, key):
        row, = ((n,self.expand(v)) for n,k,v in self.sections[sec.lower()] if k.lower()==key.lower())
        return row

    def expand(self, value):
        return re.sub('%([^%]+)%',lambda m:self.strings.get(m[1].lower(),m[0]),value)

    @staticmethod
    def parts(v):
        return [s.strip() for s in next(csv.reader([v], skipinitialspace=True))]

    def chain(self, model, cfg, service):
        models = []
        for mn,_,mfg in self.sections['manufacturer']:
            base,*decorations = self.parts(mfg)
            for arch in decorations:
                if not arch.lower().startswith('ntarm'): continue
                section = base+'.'+arch
                for n,k,v in self.sections[section.lower()]:
                    inst,*ids = self.parts(self.expand(v))
                    if model.lower() in [s.lower() for s in ids]: models.append((mn,n,section,inst,self.expand(k)))
        (mn,n,section,inst,description), = models
        need(cfg.lower() in (inst.lower(),inst.lower()+'.nt',inst.lower()+'.ntarm'), 'descriptor/INF install disagreement: '+model)
        candidates = [cfg+'.Services',inst+'.NTarm.Services',inst+'.NT.Services',inst+'.Services']
        svcsec = next(s for s in candidates if s.lower() in self.sections)
        service_line,value = self.item(svcsec,'AddService'); name,flags,*rest = self.parts(value)
        need(name.lower() == service.lower() and int(flags,0)&2, 'wrong associated-function service: '+model)
        out = dict(manufacturer_line=mn, model_section=section, model_line=n, install=inst, description=description,
                   associated_service=name, service_section=svcsec, add_service_line=service_line)
        if name:
            binary_line,binary = self.item(rest[0],'ServiceBinary'); out.update(binary_line=binary_line, binary=binary)
        return out


def class_records(pe, raw):
    """Recognize relocatable ARM32 CLASS_BIND_INFO records, not incidental SpbCx names/imports."""
    base = pe.OPTIONAL_HEADER.ImageBase
    highlow = {e.rva for group in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]) for e in group.entries if e.type==3}
    records = []
    for sec in pe.sections:
        for m in re.finditer(re.escape(struct.pack('<I',44)),sec.get_data()):
            off = sec.PointerToRawData + m.start(); rva = sec.VirtualAddress+m.start()
            if rva%4 or rva+4 not in highlow or m.start()+44>min(sec.SizeOfRawData,sec.Misc_VirtualSize): continue
            _,name,maj,minor,build,globals_ptr,count,funcs,*_ = struct.unpack_from('<11I',raw,off)
            if maj != 1 or build != 0 or not 0<count<1024 or not base<=name<base+pe.OPTIONAL_HEADER.SizeOfImage: continue
            if rva+20 not in highlow or not base <= globals_ptr < base+pe.OPTIONAL_HEADER.SizeOfImage: continue
            text = pe.get_data(name-base,128)
            ident = re.match(rb'((?:[A-Za-z0-9_]\x00){2,48})\x00\x00',text)
            if ident:
                records.append(dict(name=ident[1].decode('utf-16le'),rva=hex(rva),version=[maj,minor,build],
                                    entries=count,globals_rva=hex(globals_ptr-base),functions_rva=hex(funcs-base) if funcs else None))
    return records


def binary(raw):
    with pefile.PE(data=raw,fast_load=True) as pe:
        need((pe.FILE_HEADER.Machine,pe.OPTIONAL_HEADER.Magic)==(0x1c4,0x10b),'not target ARMNT PE32')
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY[n] for n in ('IMAGE_DIRECTORY_ENTRY_IMPORT','IMAGE_DIRECTORY_ENTRY_BASERELOC')])
        imports = {lib.dll.decode().lower():{s.name.decode() for s in lib.imports if s.name} for lib in pe.DIRECTORY_ENTRY_IMPORT}
        binds = class_records(pe,raw)
        return {'sha256':sha(raw),'bytes':len(raw),'class_binds':binds,
                'imports_WdfVersionBindClass':'WdfVersionBindClass' in imports.get('wdfldr.sys',()),
                'imports_WdfRegisterClassLibrary':'WdfRegisterClassLibrary' in imports.get('wdfldr.sys',()),
                'RESOURCE_HUB_wide_literal':r'\Device\RESOURCE_HUB'.encode('utf-16le') in raw}, imports


def donor_control(media):
    """Narrow, non-target positive control for the PE class-bind decoder. No donor installation."""
    wim = ROOT/'.deps/windows-media/surface-rt-80-cn/sources/Install.wim'
    infpath = '/Windows/System32/DriverStore/FileRepository/tegrai2c.inf_arm_46856eca97df96ec/tegrai2c.inf'
    syspath = '/Windows/System32/Drivers/tegrai2c.sys'
    data = media['wim_file'](wim,infpath); raw = media['wim_file'](wim,syspath)
    need(sha(data)=='ec40a89fe38dc82fc73e904676b2d667f9863e8d5d5c8121cffc1bbaceb81545' and
         sha(raw)=='648009ff0060c0aeb1d8991997e3b2b16606e741109718753acd02eea5003596','donor positive control payloads')
    inf = Inf(data); models = {ACPI+hid:inf.chain(ACPI+hid,'tegrai2c_Device.NT','tegrai2c') for hid in ('NVD_I2C','NVDA0101')}
    dep = inf.item('tegrai2c_Service_Inst','Dependencies'); need(dep[1]=='SpbCx','donor dependency')
    reg, = [(i,v) for i,v in enumerate(data.decode('utf-16' if data.startswith(b'\xff\xfe') else 'cp1252').splitlines(),1)
            if 'Processor series' in v and not v.lstrip().startswith(';')]
    need(reg[1].split(',')[-1].strip().strip('"')=='3','donor processor series')
    b,_ = binary(raw); row, = b['class_binds']
    need(b['imports_WdfVersionBindClass'] and (row['name'],row['rva'],row['version'],row['entries'])==('SPBCx','0x7078',[1,0,0],13),'donor SpbCx client control')
    return {'scope':'Non-target Surface RT control; only these two payloads are hashed. Not Mocha/15035 evidence.',
            'wim':str(wim.relative_to(ROOT)), 'index':1,'inf':infpath,'inf_sha256':sha(data),'sys':syspath,
            'models':models,'SpbCx_dependency_line':dep[0],'processor_series_3_line':reg[0],'PE':b}


def audit(label, wim, digest, namespace, audio, media, hive, target, scratch):
    """Join each direct ACPI model in both hives to its package/config and reported service."""
    pin(wim, digest)
    run, node, val = media['run'], hive['hive_node'], hive['val']
    desktop = label == 'desktop'; work = scratch/label; work.mkdir()
    xml = ElementTree.fromstring(run('wimlib-imagex','info',wim,'--xml').stdout)
    ix, = xml.findall('IMAGE'); need((ix.get('INDEX'),ix.findtext('WINDOWS/ARCH'),ix.findtext('WINDOWS/VERSION/BUILD')) == ('1','5','15035'), 'wrong WIM metadata')
    listing = [p for p in run('wimlib-imagex','dir',wim,1).stdout.decode().splitlines() if p.startswith('/')]
    paths = {p.lower():p for p in listing}
    store = {p.rsplit('/',2)[-2]:p for p in paths if p.startswith(REPO) and p.count('/')==6 and p.endswith('.inf')}
    loose = sorted(p for p in paths if not p.startswith('/windows/') and p.endswith('.inf'))
    need(loose == ([] if desktop else ['/mochatriad/drivers/audio/mochaaud.inf','/mochatriad/drivers/touch/mochatouchvhf.inf']), 'loose package set')
    hives, hashes, packages, models, count = {}, {}, {}, {}, {}
    for hname in ('SYSTEM','DRIVERS'):
        path = paths['/windows/system32/config/'+hname.lower()]; f = work/hname
        raw = media['wim_file'](wim,path); hashes[hname]=sha(raw); f.write_bytes(raw)
        h = hives[hname] = hive['hivex_module']().Hivex(str(f)); pk = packages[hname] = hive['packages'](h)
        leaves = h.node_children(node(h,DB+'DeviceIds\\ACPI')); count[hname] = len(leaves)
        for n in leaves:
            need(not h.node_children(n),'non-leaf direct ACPI model')
            model = ACPI+h.node_name(n).upper(); rows = hive['resolve'](h,pk,model)
            need(rows,'empty indexed model '+model); models.setdefault(model,[]).extend(dict(hive=hname,**row) for row in rows)
    pk = [p.lower() for pack in packages.values() for p in pack]
    need(set(pk)==set(store) and len(pk)==len(store)==(324 if desktop else 179), 'two indexes versus INF package directories')
    need(count == ({'SYSTEM':52,'DRIVERS':5} if desktop else {'SYSTEM':50,'DRIVERS':1}), 'ACPI index coverage')
    def resolve(model):
        return [dict(hive=name,**r) for name,h in hives.items() for r in hive['resolve'](h,packages[name],model)]
    levels = {k:val(hives['SYSTEM'],'Select',k) for k in ('Current','Default')}
    need(levels == {'Current':1,'Default':1},'selected control set')
    ctl = 'ControlSet001\\'; sy = hives['SYSTEM']
    def service(name):
        k = ctl+'Services\\'+name
        if node(sy,k):
            return {s:val(sy,k,s) for s in ('Type','Start','ImagePath','DependOnService','DisplayName')}
        return None
    def installed(row):
        p = row['ImagePath'].lower().replace('\\','/').lstrip('/').removeprefix('systemroot/').removeprefix('%systemroot%/')
        need(p.startswith('system32/'),'unexpected driver path: '+p); return '/windows/'+p
    def spellings(hid):
        ids = [ACPI+hid,hid,'*'+hid]
        if len(hid)==8: ids.append(ACPI+'VEN_'+hid[:4]+'&DEV_'+hid[4:])
        return ids
    queries = {name:{s:resolve(s) for s in spellings(d['hid'])} for name,d in namespace.items()}
    need(not any(hit for item in queries.values() for hit in item.values()), 'new exact HID in the staged indexes')
    donors = {s:resolve(ACPI+s) for s in ('NVD_I2C','NVDA0101','NVDA0120','NVDAF241','NVDA0105')}
    donor_svc = {s:service(s) for s in ('tegrai2c','NVidiaPmu','nvpep')}
    need(not any(donors.values()) and not any(donor_svc.values()), 'donor controller/power stack present')
    donor_files = [p for p in paths if p.rsplit('/',1)[-1] in ('tegrai2c.sys','pmu.sys','nvpep.sys')]
    need(not donor_files,'donor SYS present')

    # Read binaries for direct ACPI services and the named infrastructure, not all packages or radios.
    names = {row['service'] for rows in models.values() for row in rows if row['service']}
    services = {s:service(s) for s in sorted(names|{'ACPI','AcpiEx','SpbCx'})}
    syspaths = {s:installed(v) for s,v in services.items() if v and v['ImagePath']}
    need(set(syspaths.values())<=set(paths),'indexed ACPI service binary missing from WIM')
    facts = {'*PNP0C08':('acpi.inf','ACPI'), 'PNP0C08':('acpi.inf','ACPI'),
             ACPI+'PNP0C50':('hidi2c.inf','hidi2c'), ACPI+'NVDA0112':('sdbus.inf','sdbus'),
             ACPI+'NVDA0212':('sdbus.inf','sdbus'), ACPI+'PNP0D40':('sdbus.inf','sdbus'),
             ACPI+'PNP0C31':('tpm.inf','TPM'), ACPI+'PNP0CA0':('ucmucsi.inf','UcmUcsi'),
             ACPI+'QCOM24B6':('urssynopsys.inf','UrsSynopsys')}
    for n in (2,3,4): facts[r'PCI\VEN_8086&DEV_080'+str(n)] = ('machine.inf','')
    extras = {ACPI+'ACPI000D':('acpipmi.inf','AcpiPmi'), ACPI+'ARMH0061':('pl061gpio.inf','pl061gpio')}
    if desktop: facts.update(extras)
    else: need(not any(resolve(m) for m in extras),'unexpected desktop-only model')
    selected = {k:resolve(k) for k in facts}
    requested = set(syspaths.values())|set(loose)|{p[:-4]+'.sys' for p in loose}
    for model,rows in selected.items():
        row, = rows; f,s = facts[model]; need((row['inf'].lower(),row['service'])==(f,s),'unexpected selected model: '+model)
        requested.add(store[row['package'].lower()])
    nfc = [d for d in store if d.startswith('msnfci2c547.inf_')]; need(len(nfc)==int(desktop),'NFC scope')
    if nfc:
        p = store[nfc[0]]; requested.update([p,p[:-4]+'.dll'])
    need(requested<=set(paths),'candidate extraction paths: '+str(requested-set(paths))); manifest=work/'members.txt'
    manifest.write_text('\n'.join(paths[p] for p in sorted(requested))+'\n')
    run('wimlib-imagex','extract',wim,1,'@'+str(manifest),'--dest-dir='+str(work),'--preserve-dir-structure','--no-acls')
    def get(p): return (work/paths[p][1:]).read_bytes()
    pe = {s:dict(path=paths[p],**binary(get(p))[0]) for s,p in syspaths.items()}
    binds = {s:[b['name'].lower() for b in o['class_binds']] for s,o in pe.items() if o['class_binds']}
    need(not any('spbcx' in ids for ids in binds.values()), 'new SPBCx bind in an indexed ACPI service')
    need('ucmcx' in binds['UcmUcsi'] and 'urscx' in binds['UrsSynopsys'] and (('pl061gpio' in binds) == desktop), 'USB/GPIO class bind controls')
    if desktop: need('gpioclx' in binds['pl061gpio'],'missing GPIOClx positive control')
    for model,rows in selected.items():
        row, = rows; p = store[row['package'].lower()]; data = get(p); inf = Inf(data)
        chain = inf.chain(model,row['configuration'],row['service'])
        chain.update(inf_path=paths[p], inf_sha256=sha(data))
        if row['service']:
            need(chain['binary'].lower().removeprefix('%12%\\') == syspaths[row['service']].rsplit('/',1)[-1], 'INF/SYSTEM binary disagreement: '+model)
        row['inf_chain']=chain
    library = services['SpbCx']; framework_key=ctl+r'Control\Wdf\Kmdf\SpbCx\Versions\1\1'
    need((library['DisplayName'],library['Type'],library['Start'],library['DependOnService'],val(sy,framework_key,'Service')) ==
         ('Simple Peripheral Bus Support Library',1,3,['acpiex'],'SpbCx') and pe['SpbCx']['imports_WdfRegisterClassLibrary'], 'framework class-library proof')
    # Distinguish creator of the hub name from an endpoint opening a translated connection ID.
    semantic={}
    for name,bindrva in [('AcpiEx',0xd000),('hidi2c',0x7000)]:
        raw=get(syspaths[name]); need(sha(raw)==target['DRIVERS'][name.lower()+'.sys'],'frozen PE code scope')
        with pefile.PE(data=raw) as obj:
            meta,tab,iat=target['pe_metadata'](obj,raw,bindrva); c=target['Sites'](obj)
            semantic[name] = dict(embedded_certificate_table=meta['embedded_certificate_table'],
                behavior=target['acpiex'](c,tab) if name=='AcpiEx' else target['hidi2c'](c,tab,iat))
    loose_rows = {}
    for p in loose:
        aud = '/audio/' in p; data=get(p); b,imports=binary(get(p[:-4]+'.sys'))
        cfg,s,ids=('Render.NT','MochaAud',[ACPI+'MOCH0002']) if aud else ('Install.NT','MochaTouchVhf',[ACPI+'MCHA0001',r'ROOT\MCHA0001'])
        chains = {hid:Inf(data).chain(hid,cfg,s) for hid in ids}
        need(not b['class_binds'] and not b['RESOURCE_HUB_wide_literal'],'loose candidate class bind')
        nt=imports['ntoskrnl.exe']; raw=get(p[:-4]+'.sys')
        if aud:
            literal=r'\BaseNamedObjects\MochaI2C1BusV1'
            need('MmMapIoSpace' in nt and 'IoCreateSynchronizationEvent' in nt and 'portcls.sys' in imports and
                 literal.encode('utf-16le') in raw and ['0x7000c000','0x90'] in audio, 'loose audio: private I2C1 path')
            role={'literal':literal,'imports':['ntoskrnl!MmMapIoSpace','ntoskrnl!IoCreateSynchronizationEvent','portcls.sys'],
                  'AUD0_I2C1_window':['0x7000c000','0x90']}
        else:
            literal='MochaTouchState'; inftext=data.decode('utf-16' if data.startswith(b'\xff\xfe') else 'cp1252')
            lower, = [(i,l.strip()) for i,l in enumerate(inftext.splitlines(),1) if 'lowerfilters' in l.lower() and '"vhf"' in l.lower()]
            need('ExGetFirmwareEnvironmentVariable' in nt and 'MmMapIoSpace' not in nt and literal.encode('utf-16le') in raw,
                 'loose touch: firmware state consumer')
            role={'literal':literal,'imports':['ntoskrnl!ExGetFirmwareEnvironmentVariable'],'vhf_lower_filter':list(lower)}
        loose_rows[paths[p]] = dict(sha256=sha(data),models=chains,pe=b,import_modules=sorted(imports),role=role)
    nfc_detail = None
    if nfc:
        pkg=nfc[0]; hname, = [n for n,v in packages.items() if pkg in [s.lower() for s in v]]
        hd = hives[hname]; base = DB+'DriverPackages\\'+pkg+'\\Descriptors'; des = node(hd,base)
        inf=Inf(get(store[pkg])); rows = {key:list(inf.item(section,key)) for section,key in [('msnfci2c547.nt.services','AddService'),
                ('msnfci2c547.nt.wdf','UmdfService'),('msnfci2c547_install','ServiceBinary'),('msnfci2c547_install','UmdfExtensions')]}
        need('manufacturer' not in inf.sections and (not des or not hd.node_children(des)) and rows['AddService'][1].startswith('WUDFRd,') and
             rows['UmdfExtensions'][1]=='NfcCx0102' and rows['ServiceBinary'][1].endswith('MSNfcI2C547.dll'), 'NFC user-mode endpoint configuration')
        p=store[pkg][:-4]+'.dll'; b,_=binary(get(p)); nfc_detail=dict(hive=hname,inf=paths[store[pkg]],sha256=sha(inf.raw),
                 has_manufacturer_models=False,indexed_descriptors=0,install_directives=rows,staged_dll=paths[p],dll=b)
    return {'name':ix.findtext('NAME'),'wim_sha256':digest,'index':1,'arch':5,'build':15035,'hive_sha256':hashes,
            'selected_control_sets':levels,'packages_per_hive':{n:len(v) for n,v in packages.items()},'staged_package_total':len(store),
            'direct_ACPI_leaves_per_hive':count,'all_direct_ACPI_index_configurations':models,'field_exact_HID_spellings_in_indexes':queries,
            'known_donor_ACPI_ID_queries':donors,'known_donor_services':donor_svc,'known_donor_filenames':donor_files,
            'selected_INF_associations':selected, 'service_records':services,'ACPI_service_and_infrastructure_PE':pe,
            'recognized_relocatable_class_binds':binds,'SPBCx_framework_registry_key':framework_key,
            'AcpiEx_and_HID_Thumb_evidence':semantic,'separate_board_packages':loose_rows,'NFC_user_mode_candidate':nfc_detail,
            'limits':'Exact queried HID spellings are not an emulation of compatible ID generation, PnP rank, or policy. Direct ACPI-indexed service PEs and named infrastructure/loose packages were inspected, not every binary, arbitrary non-ACPI service, or nonstandard binding ABI.'}


def measure(workdir):
    """Return deterministic JSON data; caller provides an existing disposable scratch parent."""
    media = script(ROOT/'windows-desktop/touch-pe/media.py','ef30b9c824208b41121a5360088d66218ca0ba5e6d9bcc28bd3f612769f4d187')
    hive = script(TRI/'gpu-target-providers/check.py','310b690efced4c2b439dc532db16271d8ea150879394a76b95199abc5ddb990d')
    target = script(TRI/'gpu-pmic-connection/target.py','c9d92cf7ab62e551a6a7419f514788c91a2a6fe7b500c18735aefae55ac0e181')
    with TemporaryDirectory(prefix='i2c5-match-', dir=workdir) as tmp:
        work = Path(tmp); board_data, audio = board(work); field = work/'nested.wim'
        media['copy_wim'](media['fat_volume'](FIELD,board_data['disk_offset']),field)
        images = {name:audit(name,wim,pin_,board_data['field_namespace'],audio,media,hive,target,work)
                  for name,wim,pin_ in [('desktop',DESKTOP,DESK_SHA),('field',field,WIM_SHA)]}
        control = donor_control(media)
    return {'schema':'mocha-i2c5-host-binding/1','field_board':board_data,'images':images,'different_board_positive_control':control,
            'usable_board_specific_host_pmic_chain_identified':False, 'PnP_selection_executed':False,'production_trust_verified':False,
            'scope':'Pinned local files. The board namespace belongs to field firmware, not the desktop WIM. Indexed models, INF associations, class-bind records, literal references and declared resources are not dynamic PnP, trust, allocations, rail control, or a DFLL/firmware handoff.'}


if __name__ == '__main__':
    with TemporaryDirectory() as directory:
        print(json.dumps(measure(Path(directory)),indent=2,sort_keys=True))
