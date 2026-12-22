"""Read two pinned FDTs and linked instructions from the frozen RAM candidate."""
import hashlib
import importlib.util
import json
from pathlib import Path
import struct

HERE = Path(__file__).resolve().parent
TRI = HERE.parent
ROOT = TRI.parent
CLAIMS = '8c3910afadc8ece9a5c2c9198e2e3af6176fa2ae5fe76c9a45c3abdc0621401b'
OEM = '4a274221594e83fee7a721a69e3178f5a8c1474302eb948165f2166e78661f54'


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def pinned(f, h):
    need(f.is_file() and not f.is_symlink(), 'not a regular study input: '+str(f))
    b = f.read_bytes()
    need(sha(b) == h, 'changed study input: '+str(f))
    return b


def module(name, path, digest):
    pinned(path, digest)
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def linked(p):
    def word(a):
        need(p.base <= a <= p.lo-4 and a % 4 == 0, 'not an A32 firmware word')
        return struct.unpack_from('<I', p.head, a-p.base)[0]

    def mov(site, rd):
        w = word(site)
        need(w >> 12 == (0xe3a00 | rd), 'not expected unconditional MOV immediate at '+hex(site))
        rot, v = (w >> 8 & 15)*2, w & 255
        return (v >> rot | v << (32-rot)) & 0xffffffff

    def bl(site, dest):
        w = word(site)
        need(w >> 24 == 0xeb and site + 8 + 4*((w & 0x7fffff)-(w & 0x800000)) == p.sym(dest),
             'not expected A32 call at '+hex(site)+' -> '+dest)
        return {'site':hex(site), 'callee':dest}

    # The 80-byte function includes the conditional error exit following lookup.
    pin = p.sym('pin_mux_mmc')
    digest = sha(p.head[pin-p.base:pin-p.base+80])
    need(digest == '7bfd1c5a6bb5f55ce66ed9208ed749e4a70fb5101dc06fb700ba17371e33de7a', 'pin mux code')
    calls = [bl(0x80a050d4, 'pin_mux_mmc'), bl(pin+20, 'i2c_get_chip_for_busnum')]
    seq, addr, width = [mov(pin+off, rd) for off,rd in [(12,0),(8,1),(4,2)]]
    need([seq, addr, width] == [0,0x58,1], 'board PMIC target arguments')
    pin_bytes = []
    for offset in (0x30, 0x44):
        calls.append(bl(pin+offset, 'dm_i2c_reg_clrset'))
        pin_bytes.append({'register':mov(pin+offset-8, 1), 'clear_mask':mov(pin+offset-12, 2)})
    need(pin_bytes == [{'register':0xfb, 'clear_mask':1}, {'register':0xfe, 'clear_mask':3}], 'board RMW')
    calls.extend([bl(0x80a3691c,'dm_i2c_read'),bl(0x80a36948,'dm_i2c_write')])
    touch = []
    for imm, site in [(0x80a6a088,0x80a6a090),(0x80a6a094,0x80a6a0a0),
                      (0x80a6a15c,0x80a6a168),(0x80a6a19c,0x80a6a1a4)]:
        touch.append({'register':mov(imm,1), **bl(site,'pmic_reg_read')})
    need([x['register'] for x in touch] == [0x54,0x55,0x3c,0x54], 'touch read sites')
    cli = [bl(0x80a166b0,'dm_i2c_read'), bl(0x80a16868,'dm_i2c_read')]
    launcher = [bl(0x80a82c44,'efi_load_image'),bl(0x80a82d10,'do_bootefi_exec')]
    return {'board_pin_mux_sha256':digest, 'uboot_bus_sequence':seq, 'target_address':addr,
            'register_bytes':width, 'board_pin_mux_updates':pin_bytes, 'board_calls':calls,
            'touch_startup_reads':touch, 'compiled_cli_read_sites':cli, 'efi_launcher_sites':launcher,
            'read_on_tablet_measured':False}


def windows_runtime(image, disk_offset, digest, workdir):
    """Inspect PE version/import/export metadata, not driver load or dispatch."""
    import pefile
    media = module('smps_media', ROOT/'windows-desktop/touch-pe/media.py',
                   'ef30b9c824208b41121a5360088d66218ca0ba5e6d9bcc28bd3f612769f4d187')
    wim = workdir/'target.wim'
    media.copy_wim(media.fat_volume(image, disk_offset), wim)
    need(media.sha(wim) == digest, 'field WIM mismatch')
    ix = media.wim_index(wim)
    need((ix['index'],ix['architecture'],str(ix['build'])) == (1,'ARM','15035'), 'wrong Windows runtime')
    expected = {'Wdf01000.sys':('13b08670a1161079ff2e900bdd07c9d2deabeb7d26110bc650a4106a90ccd54e',[1,21,15035,0]),
                'WdfLdr.sys':('a8fdcc9a0881a3b095e5897ddf0ea42ef698b75c613ba0f24291cbc2b52bfa8a',[1,21,15035,0]),
                'SpbCx.sys':('00afa31292af4e12d2de7776e8d9c0aed86d2fb1c80d0af9c79a95f0494bece2',[10,0,15035,0])}
    rows = {}
    for name,(h,version) in expected.items():
        raw = media.wim_file(wim,'Windows/System32/drivers/'+name)
        need(sha(raw) == h, 'changed runtime payload: '+name)
        with pefile.PE(data=raw) as pe:
            need((pe.FILE_HEADER.Machine,pe.OPTIONAL_HEADER.Magic) == (0x1c4,0x10b), 'not ARMNT PE32: '+name)
            vs = pe.VS_FIXEDFILEINFO[0]
            ver = [vs.FileVersionMS>>16, vs.FileVersionMS&65535, vs.FileVersionLS>>16, vs.FileVersionLS&65535]
            need(ver == version, 'wrong fixed file version: '+name)
            imports = sorted(s.name.decode('ascii') for lib in pe.DIRECTORY_ENTRY_IMPORT
                             if lib.dll.lower() == b'wdfldr.sys' for s in lib.imports if s.name)
            exports = getattr(pe,'DIRECTORY_ENTRY_EXPORT',None)
            binding = sorted(s.name.decode('ascii') for s in (exports.symbols if exports else ())
                             if s.name in (b'WdfVersionBind',b'WdfVersionBindClass',b'WdfRegisterLibrary'))
            rows[name] = {'sha256':h,'bytes':len(raw),'file_version':ver,'wdfldr_imports':imports,'binding_exports':binding}
    need('WdfVersionBind' in rows['WdfLdr.sys']['binding_exports'] and
         'WdfRegisterLibrary' in rows['Wdf01000.sys']['wdfldr_imports'] and
         'WdfVersionBind' in rows['SpbCx.sys']['wdfldr_imports'], 'missing target binding records')
    return {'wim_sha256':digest, 'index':ix['index'], 'components':rows, 'binding_executed':False}


def measure(workdir):
    evidence = json.loads(pinned(TRI/'gpu-controller-claims/receipt.json', CLAIMS))
    f = evidence['field']; proj = evidence['projections']['I2C5']
    need(not evidence['access_granted'] and proj['classification'] == 'no_listed_intersection', 'field scope changed')
    loader = module('smps_packed', TRI/'cpu-mp-field/replay.py', '1b96a9cab36fd7b91e8f6786f23130128690bdd1e3a69f4cf99865b1df402891')
    dt = module('smps_trees', TRI/'gpu-board-bindings/trees.py', '7f8c2f0e7edc8be799dd9db642bca4ba0982bd43ae8bd9b6d52bb9a676e5a613')
    pinned(dt.FDTGET,'02067b9a02fa8408bacc412e0185c75623e6d63e6b000f106a3bc9adecd1cc81')
    image = ROOT/f['image_path']
    p = loader.Packed(image, image.parent/'firmware.nm')
    need(p.digest == f['image_sha256'] and p.map_hash == f['map_sha256'], 'field firmware mismatch')
    of = 2048+p.end-p.base
    with image.open('rb') as s:
        s.seek(of); hdr = s.read(8); tag,n = struct.unpack('>II',hdr)
        need(of == f['dtb_file_offset'] and tag == 0xd00dfeed and n == 28861, 'field tree extent')
        raw = hdr+s.read(n-8)
    need(sha(raw) == f['dtb_sha256'], 'field tree changed')
    local = workdir/'ram.dtb'; local.write_bytes(raw)
    t = dt.Tree(local); bus = dt.I2C; pm = dt.power(t,True)
    old = ROOT/'build/windows-avwifi-15035/wifi-board/miui-cn-board.dtb'
    pinned(old,OEM); oem = dt.Tree(old); stock = dt.power(oem,False)
    flags = ('nvidia,require-cldvfs-clock','nvidia,bit-banging-xfer-after-shutdown')
    need(all(oem.raw(bus,key) == b'' for key in flags), 'stock bus ownership conditions changed')
    scl, sda = (oem.cells(bus,key) for key in ('scl-gpio','sda-gpio'))
    need(len(scl) == len(sda) == 3 and scl[0] == sda[0] and (scl[1:],sda[1:]) == ([206,0],[207,0]),
         'stock PZ6/PZ7 power-I2C lines changed')
    dfll = '/clock@70110000'; cn = t.strings(dfll,'clock-names'); cv = t.cells(dfll,'clocks')
    need(t.strings(dfll,'compatible') == ['nvidia,tegra124-dfll'] and t.strings(dfll,'status') == ['disabled'] and
         cn == ['soc','ref','i2c'] and len(cv) == 6 and cv[4:6] == t.cells(bus,'clocks') and
         t.cells(dfll,'reg')[4:6] == [0x70110100,256], 'field DFLL dependency changed')
    link = linked(p)
    need(t.strings('/aliases','i2c0') == [bus] and t.cells(bus,'reg') == [int(proj['requested'][0],16),256]
         and pm['i2c_address'] == stock['i2c_address'] == link['target_address'], 'PMIC target disagreement')
    dma = t.cells(bus,'dmas'); clocks = t.cells(bus,'clocks'); reset = t.cells(bus,'resets')
    need(t.strings(bus,'compatible') == ['nvidia,tegra124-i2c','nvidia,tegra114-i2c'] and
         clocks == reset == [t.cells(dt.CAR,'phandle')[0],47] and len(dma)==4 and dma[:2]==dma[2:] and dma[1]==24 and
         t.strings(bus,'clock-names')==['div-clk'] and t.strings(bus,'reset-names')==['i2c'] and
         t.strings(bus,'dma-names')==['rx','tx'] and t.cells(bus,'interrupts')==[0,53,4] and
         t.cells(bus,'clock-frequency')==[400000] and t.cells(pm['path'],'interrupts')==[0,86,4], 'field bus profile')
    return {'claims_sha256':CLAIMS, 'image_sha256':p.digest, 'map_sha256':p.map_hash, 'ram_dtb_sha256':sha(raw),
            'stock_dtb_sha256':OEM, 'stock_supply':stock['smps45'], 'ram_declared_rails':pm['regulator_nodes'],
            'i2c5':{'base':t.cells(bus,'reg')[0], 'bytes':t.cells(bus,'reg')[1], 'compatible':t.strings(bus,'compatible'),
                    'clock_reset_id':clocks[1], 'irq_specifier':t.cells(bus,'interrupts'), 'rx_tx_dma_requests':dma[1::2],
                    'clock_frequency_hz':t.cells(bus,'clock-frequency')[0], 'primary_7bit_address':pm['i2c_address']},
            'ownership_dependencies':{'stock_i2c5_flags':list(flags),'stock_scl_sda_gpio':[scl[1],sda[1]],
                                      'dfll_field_status':t.strings(dfll,'status')[0],
                                      'dfll_i2c_clock_id':cv[5],'dfll_integrated_i2c_region':t.cells(dfll,'reg')[4:6]},
            'windows_runtime':windows_runtime(image, p.disk_offset, f['drivers']['wim_sha256'], workdir),
            'firmware':link, 'windows_resource_grant_observed':False}
