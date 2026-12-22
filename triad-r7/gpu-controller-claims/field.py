"""Read the R47 image named in the physical transfer receipt; inspect, never boot."""
import hashlib
import importlib.util
import json
from pathlib import Path
import runpy
import struct
import sys

import pefile

from audio_layout import measure as measure_audio_layout
from claims import Claim, Span

sys.dont_write_bytecode = True
TRIAD = Path(__file__).resolve().parent.parent
ROOT = TRIAD.parent
BOARD = ROOT / 'build/windows-triad-r7/passive-board'
BOOT = 'a907a29fffe73e8282d6455de30af1d3d90e5b0e5b3f3b2c70e33ae21df4cc5d'
BUILD = '1a2a5d7446fe4d1de32e1e530bead21f2c9aea424b11f1af91e6a1ee68e993ff'
IMAGE = '07d8a7bbfd6de3d1ec0172dac561866150d31f88289d7c2ffa73091859238f5b'
MAP = '01a64f7cc22893c37bb1166e4ce4b232f55030f4c1c4c111cc6536a2cb778038'
DT = '319a56983e1e3a3f7d1847f199becb19c38a8e78bbfda9d8d620032c69949063'
WIM = '7b0ca63fdc05a3a7f91bb403c755189a7085f9fd543aa84a05da69e5010241a9'
DSDT = 'ed1aa7b1f329c4bd16636b6cd4df8bb22220eb79ea17274b38e4237945e11aa5'
SSDT = 'b1eb27d826af58bc55201a698061c3aab806900ac4be76798ea5cf82a9c084fc'


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pin(path, digest):
    need(path.is_file() and not path.is_symlink(), 'expected regular file: ' + path.name)
    b = path.read_bytes()
    need(sha(b) == digest, 'input changed: ' + path.name)
    return b


def load(name, script, digest):
    pin(script, digest)
    spec = importlib.util.spec_from_file_location(name, script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def runtime(p):
    def word(a):
        need(p.base <= a <= p.lo - 4 and a % 4 == 0, 'outside A32 prefix')
        return struct.unpack_from('<I', p.head, a - p.base)[0]

    def literal(a, rd):
        w = word(a)
        need(w & 0xfffff000 == (0xe59f0000 | (rd << 12)), 'unexpected literal load')
        return word(a + 8 + (w & 4095))

    hw = p.sym('mocha_touch_hw')
    need(literal(0x80a6a3d0, 7) == hw and p.sym('__efi_runtime_start') <= hw < p.sym('__efi_runtime_stop')-12,
         'unexpected runtime structure')
    i2c, car = literal(0x80a6a408, 3), literal(0x80a6a410, 3)
    need([word(a) for a in (0x80a6a40c, 0x80a6a414, 0x80a6a418, 0x80a6a41c, 0x80a6a420)] ==
         [0xe5873000, 0xe5873004, 0xe2833a07, 0xe28330dc, 0xe5873008], 'unexpected physical slot stores')
    spans = [('CAR', 4, car, 0x70), ('GPIO', 8, car+0x7000+0xdc, 4), ('I2C4', 0, i2c, 0x70)]
    sites = [a for a, dst in p.calls('mocha_touch_platform_init') if dst == p.sym('register_span')]
    need(sites == [0x80a6a2e8, 0x80a6a300, 0x80a6a318], 'unexpected conditional mapping sites')
    rows = []
    for n, ((label, slot, start, length), site) in enumerate(zip(spans, sites)):
        need(word(site-12) == 0xe3a02000 | length and word(site-8) == 0xe3a00000 | (11+n) and
             literal(site-4, 1) == hw+slot, 'mapping length, stage or pointer changed')
        rows.append({'label': label, 'start': start, 'length': length, 'call': hex(site)})
    need((i2c, car) == (0x7000c700, 0x60006358) and
         p.one_call('register_span','mocha_touch_add_mmio') == 0x80a69848 and
         p.one_call('mocha_touch_add_mmio','efi_add_memory_map') == 0x80a693a4,
         'mapping requests not linked to EFI')
    return rows


def drivers(image, disk, w, audio_ranges):
    media = runpy.run_path(str(ROOT / 'windows-desktop/touch-pe/media.py'))
    vol = media['fat_volume'](image, disk)
    wim = w / 'field.wim'
    media['copy_wim'](vol, wim)
    need(media['sha'](wim) == WIM, 'wrong nested WIM')
    index = media['wim_index'](wim)
    need((index['index'], index['architecture'], index['build']) == (1, 'ARM', '15035'), 'wrong target index')
    def payload(path, digest):
        b = media['wim_file'](wim, 'MochaTriad/Drivers/' + path)
        need(sha(b) == digest, 'wrong driver payload: ' + path)
        return b
    ad = payload('Audio/MochaAud.sys', '69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d')
    inf = payload('Audio/MochaAud.inf', '90e93a5c7c51d6f68a46a725adfeaec38879ce546c2bb32df333593eb273059d')
    td = payload('Touch/MochaTouchVhf.sys', '74dfbebddd3f755566cdb5a33f62a3092c443dc0ff31f1e55a2d8b70ef3db768')
    text = inf.decode('utf-16' if inf.startswith(b'\xff\xfe') else 'ascii')
    need(any(s.split(';', 1)[0].strip().upper().endswith(r', ACPI\MOCH0002') or
             s.split(';', 1)[0].strip().upper().endswith(r',ACPI\MOCH0002') for s in text.splitlines()), 'wrong INF model')
    shape = b''.join(struct.pack('<II', int(b,16), int(n,16)) for b,n in audio_ranges)
    need(len(shape) == 13*8 and ad.count(shape) == 1, 'incomplete or ambiguous audio resource table')
    with pefile.PE(data=ad) as pa, pefile.PE(data=td) as pt:
        for pe in (pa, pt):
            need((pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic) == (0x1c4, 0x10b), 'not ARMNT PE32')
        off = ad.index(shape); rva = pa.get_rva_from_offset(off); base = pa.OPTIONAL_HEADER.ImageBase
        refs = [0x2e68, 0x313c]
        need((off, rva) == (0x5610, 0x6610) and all(pa.get_dword_at_rva(a) == base+rva and
             pa.get_section_by_rva(a).Characteristics & 0x20000000 for a in refs), 'audio image table reference')
        def imports(pe):
            return {s.name: s.address - pe.OPTIONAL_HEADER.ImageBase for m in pe.DIRECTORY_ENTRY_IMPORT
                    for s in m.imports if m.dll.lower() == b'ntoskrnl.exe' and s.name}
        ai, ti = imports(pa), imports(pt)
        need(ai[b'MmMapIoSpace'] == 0x6074 and ai[b'MmUnmapIoSpace'] == 0x6078 and
             b'MmMapIoSpace' not in ti and ti[b'ExGetFirmwareEnvironmentVariable'] == 0x501c and
             'MochaTouchState'.encode('utf-16-le') in td, 'unexpected driver interfaces')
    return {'wim_sha256': WIM, 'wim_bytes': wim.stat().st_size, 'index': index, 'esp_file_offset': int(vol.rsplit('@@', 1)[1]),
            'audio': {'sys_sha256': sha(ad), 'inf_sha256': sha(inf), 'model': r'ACPI\MOCH0002',
                      'table_entries': 13, 'table_file_offset': hex(off), 'table_rva': hex(rva),
                      'table_pointer_rvas': [hex(a) for a in refs], 'map_iat_rva': hex(ai[b'MmMapIoSpace']),
                      'layout_replay': measure_audio_layout(ad, audio_ranges)},
            'touch': {'sys_sha256': sha(td), 'firmware_variable_import': True, 'direct_map_import': False}}


def inputs(w):
    pmod = load('claim_packed', TRIAD/'cpu-mp-field/replay.py', '1b96a9cab36fd7b91e8f6786f23130128690bdd1e3a69f4cf99865b1df402891')
    acpi = load('claim_aml', TRIAD/'gpu-acpi-providers/check.py', 'ce6a5484685edaf1f36688f96fd11c4298de6b5f16962f1b1900e1c250541469')
    fdt = load('claim_dt', TRIAD/'gpu-board-bindings/trees.py', '7f8c2f0e7edc8be799dd9db642bca4ba0982bd43ae8bd9b6d52bb9a676e5a613')
    pin(acpi.IASL, '07f0c8166ff1a65f3d11484fc7597dd6f24a22befe77f1bde81d871367a08327')
    pin(fdt.FDTGET, '02067b9a02fa8408bacc412e0185c75623e6d63e6b000f106a3bc9adecd1cc81')
    boot = json.loads(pin(TRIAD/'2026-12-05-passive-cpu-mp-channel-boot.json', BOOT))
    history = json.loads(pin(TRIAD/'2026-12-05-passive-cpu-mp-channel-history.json', '2f42a3b46052c879bb339924cc7be00bedc551ba0c1be95588e9c117ecf73706'))
    old = json.loads(pin(TRIAD/'2026-12-05-passive-state-origin-gpu.json', '7b2ccdd3a7f376e6350a16ce506480fb221e33fc6d3f2d213c2ba8446a915724'))
    image = pmod.OUT / pmod.IMAGE
    meta = json.loads(pin(pmod.OUT/'verification.json', BUILD))
    p = pmod.Packed(image, pmod.OUT/'firmware.nm')
    need(p.digest == meta['sha256'] == boot['host_image']['sha256'] == history['same_session']['host_image_sha256'] == IMAGE and
         p.map_hash == meta['map_sha256'] == MAP and p.disk_offset == meta['layout']['disk_offset'] == 972800 and
         meta['inherited_wim_sha256'] == WIM and boot['host_image']['media_audit_sha256'] == BUILD and
         history['same_session']['boot_receipt_sha256'] == BOOT and boot['action']['exit_code'] == 0 and
         history['other_hardware_on_this_screen']['GK20A_hardware_draw'] is None and old['same_session']['host_image_sha256'] != IMAGE
         and old['interpretation']['problem_code_decimal'] == 28, 'receipt linkage')
    dsdt, ssdt = pin(BOARD/'dsdt-1cpu.aml', DSDT), pin(BOARD/'gpu.aml', SSDT)
    slices, aml = {}, {}
    for key, sym, expect in [('dsdt_template_body', 'cpu_aml', dsdt[36:]), ('gpu_ssdt', 'gpu_ssdt', ssdt)]:
        pos = p.sym(sym) - p.base
        b = p.head[pos:pos+len(expect)]
        need(b == expect and p.head.count(b) == 1, 'unexpected field ' + sym)
        slices[key] = b
        aml[key] = {'file_offset': hex(2048+pos), 'bytes': len(b), 'sha256': sha(b)}
    ns = acpi.tables(slices, dsdt)
    claims = []
    for name, d in ns.items():
        for i,(b,n) in enumerate(d['fixed_rw_base_length']):
            claims.append(Claim(f'{name}._CRS[{i}]', 'ACPI FixedMemory32', Span(int(b,16),int(n,16))))
        for label, space, b, n in d['operation_regions']:
            need(space == 'SystemMemory', 'unexpected AML address space')
            claims.append(Claim(name+'.'+label, 'AML SystemMemory OpRegion', Span(int(b,16),int(n,16))))
    rt = runtime(p)
    for row in rt:
        claims.append(Claim('touch.'+row['label'], 'EFI conditional runtime mapping request', Span(row['start'],row['length'])))
    dt_off = 2048+p.end-p.base
    with image.open('rb') as s:
        s.seek(dt_off); hdr = s.read(8)
        tag, size = struct.unpack('>II',hdr)
        need(tag == 0xd00dfeed and size == 28861 and dt_off == meta['layout']['dtb_offset'], 'wrong appended DT')
        raw = hdr+s.read(size-8)
    need(sha(raw) == DT == meta['layout']['dtb_sha256'], 'wrong field DT body')
    path = w/'field.dtb'; path.write_bytes(raw)
    dt = fdt.Tree(path); gpu = fdt.decode(path, True)
    controllers = {k: Span(*dt.cells(n,'reg')) for k,n in [('CAR',fdt.CAR),('PMC','/pmc@7000e400'),('I2C5',fdt.I2C)]}
    need(controllers == {'CAR':Span(0x60006000,4096),'PMC':Span(0x7000e400,1024),'I2C5':Span(0x7000d000,256)}, 'controller drift')
    wim = drivers(image, p.disk_offset, w, ns['AUD0']['fixed_rw_base_length'])
    receipt = {'image_sha256': IMAGE, 'image_bytes': image.stat().st_size, 'image_path': str(image.relative_to(ROOT)),
               'boot_receipt_sha256': BOOT, 'map_sha256': MAP, 'disk_file_offset': p.disk_offset,
               'aml': aml, 'dtb_sha256': DT, 'dtb_file_offset': dt_off, 'runtime_mapping_requests': rt,
               'gpu_clock_ids': [x['argument'] for x in gpu['clocks']], 'gpu_reset_ids': [x['argument'] for x in gpu['resets']],
               'control_dt_gpu_status': gpu['status_property'], 'control_dt_pmic_address': hex(gpu['pmic']['i2c_address']),
               'control_dt_pmic_rails': gpu['pmic']['regulator_nodes'], 'drivers': wim,
               'earlier_physical_gpu_observation': {'image':old['same_session']['host_image_sha256'], 'problem_code':28},
               '23_22_screen_gpu_draw': None}
    return claims, controllers, receipt
