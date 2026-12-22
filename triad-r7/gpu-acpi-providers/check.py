#!/usr/bin/python3
"""Offline audit of two packaged Mocha firmware namespaces and their audio/touch contracts."""
import argparse
import hashlib
import json
import re
import struct
import subprocess
import tempfile
import uuid
from pathlib import Path
from zipfile import ZipFile

import pefile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = ROOT / 'build/windows-triad-r7'
BOARD = BASE / 'passive-board'
IASL = ROOT / '.deps/acpica/usr/bin/iasl'
BIND = HERE.parent / 'gpu-board-bindings/receipt.json'
PAIR = BASE / 'audio-field-proposal-1/pair.json'
REFS = {'field_source': '214ce4005ef001b16b2da6011488f53c5a358072030534e2a174356027e9b608',
        'menu_9': '51fdcde07dfb28f33e1e8229276262014a5610e5cadf8037184f930219378f87'}
GUID = '885735a1-b302-48d0-8920-4d4f43485450'
VAR = {'state_name': 'MochaTouchState', 'diag_name': 'MochaTouchDiag',
       'snapshot_name': 'MochaTouchSnapshot', 'i2c_boot_name': 'MochaTouchI2cBoot'}


def need(value, why):
    if not value:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path, pin):
    need(path.is_file() and not path.is_symlink(), str(path))
    data = path.read_bytes()
    need(sha(data) == pin, 'SHA-256 mismatch: ' + str(path))
    return data


def rel(path):
    return str(path.relative_to(ROOT))


def number(s):
    return 0 if s == 'Zero' else int(s, 0)


def block(text, start):
    """Brace-delimited iASL block. These pinned inputs contain no quoted braces."""
    need(text[start] == '{', 'block start')
    depth = 1
    for m in re.finditer(r'[{}]', text[start + 1:]):
        depth += 1 if m[0] == '{' else -1
        if not depth:
            return text[start + 1:start + 1 + m.start()]
    raise ValueError('unterminated iASL block')


def resources(crs):
    # Consume the entire template (not a keyword search for I2C or a PMIC address).
    mem = r'Memory32Fixed\s*\(\s*ReadWrite\s*,\s*(0x[\dA-F]+)\s*,\s*(0x[\dA-F]+)\s*,\s*\)'
    irq = (r'Interrupt\s*\(\s*ResourceConsumer,\s*Level,\s*ActiveHigh,\s*Exclusive,\s*,\s*,\s*\)'
           r'\s*\{\s*(0x[\dA-F]+)\s*,\s*\}')
    mems, irqs = [], []
    rest = crs.strip()
    while rest:
        if m := re.match(mem, rest):
            mems.append([hex(number(x)) for x in m.groups()])
        elif m := re.match(irq, rest):
            irqs.append(number(m[1]))
        else:
            raise ValueError('unaccounted _CRS descriptor: ' + rest[:60])
        rest = rest[m.end():].strip()
    return mems, irqs


def decode(table, data, work):
    need(data[:4].decode() == table and struct.unpack_from('<I', data, 4)[0] == len(data)
         and sum(data) % 256 == 0, 'table header/checksum')
    (work/(table + '.aml')).write_bytes(data)
    subprocess.run([IASL, '-d', table + '.aml'], cwd=work, check=True, capture_output=True)
    s = re.sub(r'/\*.*?\*/|//[^\n]*', '', (work/(table + '.dsl')).read_text(), flags=re.S)
    scopes = re.findall(r'\bScope\s*\(([^)]+)\)', s)
    need(all(t.lstrip('\\') == '_SB' for t in scopes) and len(scopes) == (3 if table == 'DSDT' else 1), 'scope')
    need(not re.search(r'\b(?:Load|LoadTable|PowerResource|External|Alias|I2cSerialBus(?:V2)?|Connection)\s*\(', s), 'unexpected namespace source, power, or serial connection')
    out = {}
    for m in re.finditer(r'\bDevice\s*\((\w+)\)\s*\{', s):
        name = m[1]; t = block(s, m.end()-1)
        need(name not in out, 'duplicate device')
        scalar = dict(re.findall(r'Name\s*\(\s*(\w+),\s*("[^"]+"|0x[\dA-F]+|Zero)\s*\)', t))
        names = re.findall(r'Name\s*\(\s*(\w+),', t)
        crs = re.search(r'Name\s*\(\s*_CRS,\s*ResourceTemplate\s*\(\s*\)\s*\{', t)
        need(('_CRS' in names) == bool(crs), 'nonconstant _CRS')
        mem, irq = resources(block(t, crs.end()-1)) if crs else ([], [])
        rpat = r'OperationRegion\s*\((\w+),\s*(\w+),\s*(0x[\dA-F]+),\s*(0x[\dA-F]+)\)'
        regions = [[n, k, hex(number(b)), hex(number(l))] for n,k,b,l in re.findall(rpat, t)]
        need(len(regions) == len(re.findall(r'\bOperationRegion\s*\(', t)), 'unaccounted operation region')
        methods = re.findall(r'Method\s*\(\s*(\w+),', t)
        d = dict(path='\\_SB.'+name, table=table, names=names, hid=scalar['_HID'].strip('"'),
                 uid=number(scalar['_UID']), sta=number(scalar['_STA']) if '_STA' in scalar else None,
                 crs_present=bool(crs), fixed_rw_base_length=mem, level_high_exclusive_gsi=irq,
                 methods=methods, operation_regions=regions)
        if '_CCA' in scalar:
            d['cca'] = number(scalar['_CCA'])
        if 'XCID' in scalar:
            d['XCID_not_CID'] = hex(number(scalar['XCID']))
        if '_DSD' in names:
            need('"compatible"' in t and '"nvidia,tegra124-sdhci"' in t, 'SD property')
            d['dsd_compatible'] = 'nvidia,tegra124-sdhci'
        out[name] = d
    return out


def tables(slices, base_ref):
    with tempfile.TemporaryDirectory(prefix='mocha-provider-aml-') as temp:
        work = Path(temp)
        d = decode('DSDT', base_ref[:36] + slices['dsdt_template_body'], work)
        g = decode('SSDT', slices['gpu_ssdt'], work)
    need(list(d) == ['CPU0','SDC3','MTCH','AUD0'] and list(g) == ['G20A'], 'complete device set')
    d.update(g)
    profiles = {'CPU0': ('ACPI0007', ['_HID','_UID'], 0, None, 0, []),
                'SDC3': ('MOCH0003', ['_HID','XCID','_UID','_STA','_DSD','_CRS'], 3, 15, 1, [51]),
                'MTCH': ('MCHA0001', ['_HID','_UID','_STA'], 0, 15, 0, []),
                'AUD0': ('MOCH0002', ['_HID','_UID','_STA','_CCA','_CRS'], 0, 15, 13, [136]),
                'G20A': ('MOCH0016', ['_HID','_UID','_STA','_CRS'], 0, 15, 2, [189,190])}
    for name, q in d.items():
        need((q['hid'], q['names'], q['uid'], q['sta'], len(q['fixed_rw_base_length']), q['level_high_exclusive_gsi']) == profiles[name], 'namespace: '+name)
        if name != 'SDC3':
            need(not q['methods'] and not q['operation_regions'], 'unexpected methods/regions')
        for b,l in q['fixed_rw_base_length']:
            need(not int(b, 16) <= 0x7000d000 < int(b, 16) + int(l, 16), 'I2C5 in resource span')
    sd = d['SDC3']
    need(sd['methods'] == ['MCDS','MCKH'] and sd['XCID_not_CID'] == '0x400dd041'
         and sd['operation_regions'] == [['GPV2','SystemMemory','0x6000d504','0x34'],['CARS','SystemMemory','0x600061bc','0x4']]
         and sd['fixed_rw_base_length'] == [['0x700b0400','0x200']], 'SD-only methods')
    need(d['G20A']['fixed_rw_base_length'] == [['0x57000000','0x1000000'],['0x58000000','0x1000000']]
         and d['AUD0']['cca'] == 0, 'GPU and audio controls')
    return d


def pe_imports(raw):
    with pefile.PE(data=raw, fast_load=True) as pe:
        need(pe.FILE_HEADER.Machine == 0x1c4 and pe.OPTIONAL_HEADER.Magic == 0x10b, 'ARMNT PE32')
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
        return {imp.dll.decode().lower(): sorted(f.name.decode() for f in imp.imports) for imp in pe.DIRECTORY_ENTRY_IMPORT}


def member(z, n):
    need(z.namelist().count(n) == 1, 'ZIP member: ' + n)
    return z.read(n)


def drivers(pins, aud):
    pair = json.loads(read(PAIR, 'bc2d4cf8633c0c6bff78444659375b1e253ebe525d29b1d82cf10fbc2c4f8d0a'))
    ctl = pair['control']
    need(ctl['unsigned_byte_identical'] and ctl['all_section_metadata_and_bytes_equal'], 'archived field source/build proof')
    # Only named audio members of the two historical ZIPs. No other package is opened.
    with ZipFile(ROOT/pair['field_archive']) as z:
        a = {ext: member(z, 'drivers/audio/MochaAud.'+ext) for ext in ('sys','inf','cat')}
    hist = {}
    with ZipFile(ROOT/pair['host_inputs']) as z:
        for f in ('audio-speaker/board.c','audio-speaker/tegra.c','audio-speaker/codec.c','audio-windows/adapter.cpp'):
            b = member(z, 'source/' + f)
            need(sha(b) == pair['historical_sources'][f], f)
            hist[f] = b.decode()
    touch = ROOT/'touch/package/release-0.2.1.0/driver'
    t = {ext: read(touch/('MochaTouchVhf.'+ext), pins['Drivers/Touch/MochaTouchVhf.'+ext]) for ext in ('sys','inf','cat')}
    metadata = {}
    for label, n, pkg, version in [('Audio','MochaAud', a, '0.2.0.0'), ('Touch','MochaTouchVhf', t, '0.2.1.0')]:
        hashes = {ext: sha(b) for ext,b in pkg.items()}
        need(all(h == pins['Drivers/'+label+'/'+n+'.'+ext] for ext,h in hashes.items()), label+' signed image payload hashes')
        inf = pkg['inf'].decode('utf-16' if pkg['inf'].startswith(b'\xff\xfe') else 'ascii')
        ids = re.findall(r'^%[^%]+%\s*=\s*[^,]+,\s*((?:ACPI|ROOT)\\\w+)\s*$', inf, re.M|re.I)
        ver, = re.findall(r'^DriverVer\s*=\s*([^\r\n]+)', inf, re.M|re.I)
        need(ver.endswith(','+version) and ('ACPI\\MOCH0002' if label == 'Audio' else 'ACPI\\MCHA0001') in ids, label+' INF')
        imports = pe_imports(pkg['sys'])
        metadata[label] = dict(source=pair['field_archive']+'!drivers/audio' if label=='Audio' else rel(touch),
                               sha256=hashes, driver_ver=ver, inf_ids=ids, import_modules=sorted(imports),
                               spb_or_resource_hub_named_imports=[k for v in imports.values() for k in v if re.search('spb|resourcehub', k, re.I)])
        ntnames = imports['ntoskrnl.exe']
        if label == 'Audio':
            need('MmMapIoSpace' in ntnames and 'IoCreateSynchronizationEvent' in ntnames and 'portcls.sys' in imports, 'audio PE controls')
        else:
            need('ExGetFirmwareEnvironmentVariable' in ntnames and 'MmMapIoSpace' not in ntnames and '"vhf"' in inf.lower(), 'touch PE/INF controls')
        need(not metadata[label]['spb_or_resource_hub_named_imports'], label+' named framework import')
    b = hist['audio-speaker/board.c']
    aresources = b.split('resources[RegionCount] = {', 1)[1].split('};', 1)[0]
    ranges = [[hex(int(x, 0)), hex(int(y, 0))] for x,y in re.findall(r'\{(0x[a-f0-9]+|[0-9]+),(0x[a-f0-9]+|[0-9]+)\}', aresources)]
    event = r'\BaseNamedObjects\MochaI2C1BusV1'
    need(ranges == aud['fixed_rw_base_length'] and 'MmMapIoSpace(v->u.Memory.Start' in b
         and 'Interrupt.Vector!=136' in b and event.replace('\\', '\\\\') in b
         and event.encode('utf-16-le') in a['sys'], 'audio maps AML apertures / named event')
    need('#define RT 0x1c' in hist['audio-speaker/codec.c'] and 'amp[2] = {0x34, 0x37}' in hist['audio-speaker/codec.c']
         and 'I2C1 is also wired to the backlight' in hist['audio-speaker/tegra.c']
         and 'CLSID_PortWaveRT' in hist['audio-windows/adapter.cpp'], 'audio role')
    need('MochaTouchState'.encode('utf-16-le') in t['sys'] and uuid.UUID(GUID).bytes_le in t['sys'], 'touch PE variable and GUID')
    metadata['Audio'].update(exact_historical_source_sha256={k:pair['historical_sources'][k] for k in hist},
        source_archive=pair['host_inputs'], source_build_equivalence=rel(PAIR), private_lock=event,
        apertures_equal_to_AUD0=True, i2c1_aperture=['0x7000c000','0x90'], codec_and_amp_addresses=['0x1c','0x34','0x37'],
        endpoints='PortCls topology + WaveRT; no SPB host or GPU resource service identified')
    drv = ROOT/'touch/vhf/driver.c'
    drv_src = read(drv, 'ef766a29ade8a4fda2836b0a1e72cb98ff4938a3c1ab524574acf3f077b575f3').decode()
    need('IOCTL_MOCHA_GET_STATS' in drv_src and 'ExGetFirmwareEnvironmentVariable(&mocha_variable' in drv_src and 'UNREFERENCED_PARAMETER(translated)' in drv_src, 'touch source contract')
    metadata['Touch'].update(binary_guid=GUID, binary_wide_name='MochaTouchState', lower_filter='vhf',
        source_contract=[rel(drv),sha(drv_src.encode())], source_binding='source cross-checked by PE import, embedded name/GUID and actual INF; not a fresh byte-for-byte rebuild')
    return metadata


def firmware(board, prefix, syms):
    files = [ROOT/'touch-efi/overlay'/('mocha_touch.'+s) for s in ('c','h')]
    files += [ROOT/'touch-platform'/('mocha_touch_'+s) for s in ('platform.c','packet.c','hw.h')]
    src = {p.name: read(p, board['touch_source_sha256'][p.name]).decode() for p in files}
    p, h = src['mocha_touch_platform.c'], src['mocha_touch_hw.h']
    need('"/i2c@7000d000/tps65913@58"' in p and 'UCLASS_PMIC, PMIC_PATH, &boot.pmic' in p
         and 'prepare_rail();' in p and 'LDO3_CTRL' in p and 'SMPS10_CTRL' in p, 'boot touch PMIC path')
    windows = re.findall(r'register_span\(MT_BOOT_MAP_\w+, &hw->(\w+), (0x\w+|\d+)\)', p)
    mem = {k:hex(int(v,0)) for k,v in re.findall(r'#define MT_(I2C|CAR|GPIO)_PHYS\s+(0x[\da-f]+)UL', h)}
    spans = [[k,mem[k.upper()],hex(int(n, 0))] for k,n in windows]
    need(spans == [['car','0x60006358','0x70'],['gpio','0x6000d434','0x4'],['i2c','0x7000c700','0x70']], 'touch runtime spans')
    need('addr != MT_ADDR_RMI && addr != MT_ADDR_MXT' in p and 'addr7 != hw->sealed_addr' in src['mocha_touch_packet.c'], 'runtime seal')
    addr = dict(re.findall(r'#define MT_ADDR_(\w+)\s+(0x[0-9a-f]+)U', h))
    need(addr == {'RMI':'0x20','MXT':'0x4a'}, 'touch targets')
    def linked(n, b):
        off = 2048 + syms[n] - syms['_start']
        return prefix[off:off+len(b)] == b
    for sym,name in VAR.items():
        need(linked(sym,(name+'\0').encode('utf-16-le')) and 'u"'+name+'"' in src['mocha_touch.c'], 'linked touch variable: '+name)
    need(linked('touch_guid',uuid.UUID(GUID).bytes_le), 'linked GUID')
    start, end = [syms[k] for k in ('__efi_runtime_start','__efi_runtime_stop')]
    rt = ['mocha_touch_lookup','mocha_touch_get','mocha_touch_poll','mocha_touch_xfer','efi_get_variable_runtime']
    boot = ['mocha_touch_platform_init','pmic_reg_read','pmic_reg_write','dm_i2c_read','dm_i2c_write','tegra_gpu_config','tegra_gpu_enable_node']
    need(all(start <= syms[k] < end for k in rt) and all(syms[k] >= end for k in boot), 'separate linked sections')
    gpu = ROOT/'build/u-boot-src/arch/arm/mach-tegra/gpu.c'
    gs = read(gpu, 'ab84dc42614a5d4bb4680a1d0975edc88b3bed7ed13b340993b70edb8ae2cb3a').decode()
    need('void tegra_gpu_config(void)' in gs and 'mc_video_protect_size_mb' in gs and 'fdt_status_okay(blob, offset)' in gs, 'matching GPU source roles')
    return dict(released_source_sha256={rel(p):board['touch_source_sha256'][p.name] for p in files},
        touch_guid=GUID, runtime_output_variables=list(VAR.values()),
        boot_touch_pmic='/i2c@7000d000/tps65913@58; panel LDO3 and upstream SMPS10; not the SMPS45 GPU supply',
        runtime_mmio_spans=spans, runtime_sealed_touch_addresses=addr,
        runtime_section_half_open=[hex(start),hex(end)], runtime_symbols={k:hex(syms[k]) for k in rt},
        nonruntime_symbols={k:hex(syms[k]) for k in boot}, gpu_source=[rel(gpu),sha(gs.encode())],
        gpu_source_roles='tegra_gpu_config: VPR configuration. tegra_gpu_enable_node: FDT status only. Neither is a Windows or UEFI runtime GPU power/clock/reset interface.')


def collect():
    sibling = json.loads(read(BIND, '142429ae26a6e80c05aa92baf4ad1c8efe159cdef9193b1693b092b3ee9d7dd3'))
    bpin = '75a6526f40bf1ed444d1970897a2fd18807cd2131fc7430fa00392395e4da0fa'
    board = json.loads(read(BOARD/'verification.json', bpin)); layout = board['layout']
    nm = read(BOARD/'firmware.nm', board['nm_sha256']).decode()
    syms = {n:int(a,16) for a,n in re.findall(r'^([0-9a-f]+) \S (\w+)$',nm,re.M)}
    publisher = read(BOARD/'passive-acpi.c',board['generated_c_sha256'])
    need(b'#define WINACPI_ENTRIES 4' in publisher and b'memcpy(tables->dsdt.aml, cpu_aml' in publisher and b'tables->rsdt.entry[3] = nomap_to_sysmem(tables->gpu_table);' in publisher, 'table publisher')
    ref = read(BOARD/'dsdt-1cpu.aml', 'ed1aa7b1f329c4bd16636b6cd4df8bb22220eb79ea17274b38e4237945e11aa5')
    data = {'dsdt_template_body':ref[36:], 'gpu_ssdt':read(BOARD/'gpu.aml', 'b1eb27d826af58bc55201a698061c3aab806900ac4be76798ea5cf82a9c084fc')}
    offsets = {k:2048+syms[n]-syms['_start'] for k,n in [('dsdt_template_body','cpu_aml'),('gpu_ssdt','gpu_ssdt')]}
    previous_packages = None; previous_prefix = None; images = {}
    for role,rpin in REFS.items():
        i = sibling['images'][role]; image = ROOT/i['path']; rp = image.parent/'verification.json'
        r = json.loads(read(rp,rpin)); need(r['image'] == image.name and r['sha256'] == i['sha256'] and image.stat().st_size == i['bytes'] == r['bytes'], 'image identity')
        need(bpin == r.get('passive_board_sha256',r.get('passive_board_receipt_sha256')) and layout['disk_offset'] == 968704, 'firmware release identity')
        with image.open('rb') as f:
            prefix = f.read(layout['disk_offset'])  # stop before the GPT; sibling verified full images
        need(sha(prefix) == r['prefix_sha256'] == layout['prefix_sha256'] and prefix[:8] == b'ANDROID!' and struct.unpack_from('<I',prefix,36)[0] == 2048, 'firmware prefix')
        slices = {k:prefix[n:n+len(v)] for k,v in data.items() for n in [offsets[k]]}
        need(slices == data and all(offsets[k] == i['offsets'][k] and sha(v) == i['extracted_sha256'][k] for k,v in slices.items()), 'image AML slices')
        packages = {k:v for k,v in r['wim_delta']['unchanged_payload_sha256'].items() if k.startswith(('Drivers/Audio/','Drivers/Touch/'))}
        need(len(packages) == 6 and (previous_packages is None or packages == previous_packages) and (previous_prefix is None or prefix == previous_prefix), 'both inputs must match')
        previous_packages = packages; previous_prefix = prefix
        images[role] = dict(path=i['path'], whole_image_sha256_from_sibling=i['sha256'], firmware_prefix_sha256=sha(prefix), release_receipt=rel(rp), release_receipt_sha256=rpin)
    read(IASL,'07f0c8166ff1a65f3d11484fc7597dd6f24a22befe77f1bde81d871367a08327')
    namespace = tables(slices,ref)
    return dict(format='mocha-gpu-acpi-providers-v1', images=images,
        image_provenance='Full image hashes verified by sibling gpu-board-bindings; independently re-read both firmware prefixes here, not either disk/WIM.',
        publisher_receipt=dict(path=rel(BOARD/'verification.json'),sha256=bpin),
        aml={k:dict(offset=offsets[k], bytes=len(v), sha256=sha(v)) for k,v in slices.items()},
        reconstructed_dsdt_sha256=sha(ref), namespace=list(namespace.values()),
        board_windows_drivers=drivers(packages,namespace['AUD0']), firmware=firmware(board,prefix,syms),
        result=dict(native_i2c5_host_or_tps65913_resource_connection='not declared in these two templates',
                    gpu_power_clock_reset_provider='not declared or exported by the examined board interfaces',
                    exclusions='Not a live namespace, driver binding, target resource assignment, OS-wide library audit, proof of electrical state, or claim about other images/boards. An import-name absence alone is not proof.'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', action='store_true', help='create receipt.json exclusively; default compares without rewriting')
    args = parser.parse_args()
    body = (json.dumps(collect(), indent=2, ensure_ascii=True)+'\n').encode()
    target = HERE/'receipt.json'
    if args.record:
        with target.open('xb') as f:
            f.write(body)
    else:
        need(target.read_bytes() == body, 'receipt differs')
    print(('Recorded' if args.record else 'Verified'), rel(target), sha(body))
