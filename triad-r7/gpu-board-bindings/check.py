#!/usr/bin/python3
"""Join two archived RAM images, the OEM FDT and the photographed PnP result. No device I/O."""
import argparse
import hashlib
import importlib.util
import json
import mmap
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
from trees import FDTGET, ROOT, decode, need

HERE = Path(__file__).resolve().parent
BASE = ROOT / 'build/windows-triad-r7'
BOARD = BASE / 'passive-board'
OEM = ROOT / 'build/windows-avwifi-15035/wifi-board'
STOCK = OEM / 'miui-cn-board.dtb'
STOCK_PIN = '4a274221594e83fee7a721a69e3178f5a8c1474302eb948165f2166e78661f54'
DT_PIN = '319a56983e1e3a3f7d1847f199becb19c38a8e78bbfda9d8d620032c69949063'
DSDT_PIN = 'ed1aa7b1f329c4bd16636b6cd4df8bb22220eb79ea17274b38e4237945e11aa5'
SSDT_PIN = 'b1eb27d826af58bc55201a698061c3aab806900ac4be76798ea5cf82a9c084fc'
IMAGES = {
    'field_source': ('audio-trace', 'bf0fed46dcaf612733aa87ee707597b04c0d4c339d424b82d9b341f69f585390'),
    'menu_9': ('audio-host-path', 'b2718f1448a46bf01949e75b8da5839b7f30e4e216a8eee24540e89e1fb86931'),
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pinned(path, digest):
    need(path.is_file(), 'regular file required: '+str(path))
    b = path.read_bytes()
    need(sha(b) == digest, 'unrecognized input: '+str(path))
    return b


def fdt_size(b):
    need(struct.unpack_from('>II', b) == (0xd00dfeed, len(b)), 'bad FDT header or size')
    return len(b)


def extract(name, digest, syms, dt, dsdt, ssdt):
    directory = BASE / ('ram-passive-'+name+'-1')
    image = directory / ('mocha-triad-passive-'+name+'-1.img')
    release = json.loads((directory/'verification.json').read_bytes())
    need(release['image'] == image.name and release['sha256'] == digest and image.is_file(), 'wrong release')
    with image.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        n = len(data)
        need(n == release['bytes'] == 269516800 and sha(data) == digest, 'image digest or size mismatch')
        size, = struct.unpack_from('<I', data, 8)
        page, = struct.unpack_from('<I', data, 36)
        end = page + size
        need(data[:8] == b'ANDROID!' and page == 2048 and (end+page-1)//page*page == n, 'wrapper')
        offsets = {'control_dtb': end - fdt_size(dt),
                   'dsdt_template_body': page + syms['cpu_aml'] - syms['_start'],
                   'gpu_ssdt': page + syms['gpu_ssdt'] - syms['_start']}
        reference = {'control_dtb': dt, 'dsdt_template_body': dsdt[36:], 'gpu_ssdt': ssdt}
        extracted = {k: data[o:o+len(reference[k])] for k, o in offsets.items()}
        need(extracted == reference, 'packaged bytes at linked offsets differ from references')
    return {'path': str(image.relative_to(ROOT)), 'sha256': digest, 'bytes': n, 'offsets': offsets,
            'extracted_sha256': {k: sha(v) for k, v in extracted.items()}}, extracted


def aml(w, embedded, dsdt):
    # Reuse the existing iASL resource decoder; require the decoder input to equal the live image slice.
    spec = importlib.util.spec_from_file_location('gpu_resources', HERE.parent/'gpu-start-resources/check.py')
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    s = mod.board(w)
    need((w/'gpu.aml').read_bytes() == embedded['gpu_ssdt'], 'SSDT decoder input is not the image slice')
    strip = lambda d: re.sub(r'//[^\n]*|/\*.*?\*/', '', d, flags=re.S)
    objects = lambda d, kind: re.findall(r'\b(?:'+kind+r')\s*\(\s*([^,\s)]+)', d)
    d = strip((w/'gpu.dsl').read_text())
    names = objects(d, 'Name|Method|PowerResource|OperationRegion|External')
    need(names == ['_HID','_UID','_STA','_CRS'] and objects(d, 'Scope') == [r'\_SB'], 'GPU namespace changed')
    # DSDT header is assembled by firmware. Its template body, not its 36-byte header, occurs at cpu_aml.
    rebuilt = dsdt[:36] + embedded['dsdt_template_body']
    need(rebuilt[:4] == b'DSDT' and struct.unpack_from('<I',rebuilt,4)[0] == len(rebuilt)
         and not sum(rebuilt)%256, 'bad DSDT template identity')
    (w/'base.aml').write_bytes(rebuilt)
    subprocess.run([ROOT/'.deps/acpica/usr/bin/iasl','-d','base.aml'], cwd=w, check=True, capture_output=True)
    base = strip((w/'base.dsl').read_text())
    devices = objects(base, 'Device'); pr = objects(base, 'PowerResource')
    need(devices == ['CPU0','SDC3','MTCH','AUD0'] and not pr, 'base DSDT template namespace')
    return {'ssdt_sha256': s['sha256'], 'device': s['device'], 'hid': s['hid'], 'uid': s['uid'], 'sta': s['sta'],
            'namespace_objects': names, 'windows_rw_memory': [list(span) for span in s['memory']],
            'windows_level_high_exclusive_gsis': s['gsis'], 'dsdt_template_devices': devices,
            'dsdt_template_power_resources': pr}


def correlate(stock, ram, windows):
    raw = stock['reg_translated']; wanted = windows['windows_rw_memory']
    need(raw[:2] == ram['reg_translated'] == wanted and raw[2:] == [[0x538f0000,0x1000]],
         'board windows or exclusion of the ASIM-only region disagree')
    irq = windows['windows_level_high_exclusive_gsis']
    need(stock['irq']['specifiers'] == ram['irq']['specifiers'] and
         stock['irq']['spi_intids'] == ram['irq']['spi_intids'] == irq, 'ordered SPI/GSI declarations disagree')
    need(stock['irq']['role_names'] is None and ram['irq']['role_names'] == ['stall','nonstall'], 'IRQ role origin')
    return {'common_rw_windows': wanted, 'stock_only_range_excluded_from_windows': raw[2],
            'ordered_spi_numbers': [r[1] for r in stock['irq']['specifiers']], 'matching_crs_gsis': irq,
            'same_numeric_interrupt_phandle': stock['irq']['controller_chain'][0]['phandle'] == ram['irq']['controller_chain'][0]['phandle'],
            'same_first_interrupt_controller': stock['irq']['controller_chain'][0]['path'] == ram['irq']['controller_chain'][0]['path']}


def controls(w, stockpath, rampath, original, ram, windows):
    pm = '/i2c@7000d000/tps65913/pmic/regulators/smps45'
    cases = [
        ('shorten enclosing bus by one byte', False, 'x','/host1x','ranges', ['53000000','53000000','5ffffff'], 'span outside'),
        ('scope the stock consumer to one device', False, 's',pm+'/consumers/c1','regulator-consumer-device',['gk20a.0'], 'not the stock unscoped'),
        ('substitute regulator name for supply name', False, 's',pm+'/consumers/c1','regulator-consumer-supply',['vdd-gpu'], 'supply spelling'),
        ('use the GIC handle as the RAM immediate parent', True, 'x','/','interrupt-parent',['2'], 'wrong provider'),
        ('substitute downstream client 30 for RAM group 19', True, 'x','/gpu@57000000','iommus',['5','1e'], 'RAM specifiers'),
        ('reverse the RAM IRQ order', True, 'x','/gpu@57000000','interrupts',['0','9e','4','0','9d','4'], 'ordered SPI/GSI'),
    ]
    out = {}
    for i, (label, isram, typ, node, prop, values, reason) in enumerate(cases):
        p = w/f'control-{i}.dtb'; p.write_bytes((rampath if isram else stockpath).read_bytes())
        subprocess.run([FDTGET.with_name('fdtput'),'-t',typ,p,node,prop,*values], check=True, capture_output=True)
        try:
            modified = decode(p, isram)
            correlate(original if isram else modified, modified if isram else ram, windows)
        except ValueError as e:
            need(reason in str(e), 'wrong rejection for '+label+': '+str(e)); out[label] = str(e)
        else:
            raise ValueError('did not reject control: '+label)
    return out


def measure():
    stock_b = pinned(STOCK, STOCK_PIN)
    rec = json.loads(pinned(OEM/'oem-board.json','597b591f4c7d3cecef184ba64d5c18a9afcc3ef0388d90b82ef053ec2ce26198'))
    need(rec['dtb_sha256'] == STOCK_PIN and rec['dtb_bytes'] == fdt_size(stock_b) and
         rec['member'] == 'boot.img' and rec['dtb_offset']+len(stock_b) <= rec['boot_bytes'], 'OEM extraction receipt')
    dt = pinned(BOARD/'board-touch.dtb',DT_PIN); dsdt = pinned(BOARD/'dsdt-1cpu.aml',DSDT_PIN)
    ssdt = pinned(BOARD/'gpu.aml',SSDT_PIN)
    nm = pinned(BOARD/'firmware.nm','bb47bad44cd5bc1385e5f66adaa16dc266def0bfa903c1d70d4fec635646cfab')
    labels = {'_start','cpu_aml','gpu_ssdt'}
    syms = {n:int(v,16) for v,_,n in (l.split() for l in nm.decode().splitlines()) if n in labels}
    images, slices = {}, {}
    for label, (name, digest) in IMAGES.items():
        images[label], slices[label] = extract(name, digest, syms, dt, dsdt, ssdt)
    need(slices['field_source'] == slices['menu_9'], 'field and candidate GPU inputs differ')
    src = ROOT/'gpu-r6/board/references/kernel/drivers/gpu/nvgpu/gk20a/platform_gk20a_tegra.c'
    srcpin = '5d4bf1d09b94f154311489ecc8394c20b7239c3a244ac0d1e996a848478dad06'
    need(re.search(rb'/\* Used on ASIM only \*/\s*\.start\s*=\s*TEGRA_GK20A_SIM_BASE', pinned(src,srcpin)), 'ASIM exclusion source')
    field = json.loads(pinned(HERE.parent/'2026-12-03-passive-audio-trace.json','040ba3f378f66538b81cb81a971aa7a99a3e7d06dbc04969829b8c3da0951a89'))
    f = field['gpu']; need(field['image']['host_sha256'] == images['field_source']['sha256']
        and (f['target'], f['present_exact_nodes'], f['started'], f['problem_code'], f['allocated'], f['inf'], f['render_tested'])
        == (r'ACPI\MOCH0016',1,False,28,'none','missing',False), 'field provenance or PnP observation')
    with tempfile.TemporaryDirectory() as temp:
        w = Path(temp); rampath = w/'packaged.dtb'; e = slices['menu_9']; rampath.write_bytes(e['control_dtb'])
        stock = decode(STOCK,False); ram = decode(rampath,True); windows = aml(w,e,dsdt)
        common = correlate(stock,ram,windows); rejected = controls(w,STOCK,rampath,stock,ram,windows)
    return {'format':'mocha-gpu-board-bindings-v1', 'stock_origin_receipt': {k:rec[k] for k in
            ('archive','member','boot_sha256','boot_bytes','dtb_offset','dtb_bytes','dtb_sha256')},
            'images':images, 'stock':stock,'ram_control_dtb':ram,'windows_templates':windows,'comparison':common,
            'asim_source_sha256':srcpin, 'previous_photographed_gpu':f, 'semantic_controls_rejected':rejected,
            'scope':'Regular-file GPU declarations; no boot, live power/clock/reset ownership, resource assignment or render measured.'}


def main():
    ap = argparse.ArgumentParser(description=__doc__); m = ap.add_mutually_exclusive_group(required=True)
    m.add_argument('--record-new',action='store_true'); m.add_argument('--verify',action='store_true'); opt = ap.parse_args()
    r = measure(); path = HERE/'receipt.json'; text = json.dumps(r,indent=2,ensure_ascii=True)+'\n'
    if opt.record_new:
        with path.open('x', encoding='utf-8') as f: f.write(text)
    else:
        need(path.read_bytes() == text.encode(), 'recomputed report differs')
    print('Verified two complete RAM images, two memory windows, two ordered GSIs, stock SMPS45 vs six RAM rails;')
    print(f'{len(r["semantic_controls_rejected"])} isolated negative controls rejected. No new board observation.')


if __name__ == '__main__':
    main()
