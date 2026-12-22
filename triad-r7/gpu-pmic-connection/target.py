#!/usr/bin/python3
"""Static Resource Hub evidence from the frozen Mocha ARM 15035 RAM image."""
import configparser
import json
from pathlib import Path
import runpy
import struct
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
import pefile
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from capstone.arm_const import ARM_OP_IMM, ARM_OP_MEM, ARM_OP_REG, ARM_REG_PC

TRI = Path(__file__).resolve().parent.parent
ROOT = TRI.parent
IMAGE = Path('build/windows-triad-r7/ram-passive-cpu-mp-channel-1/mocha-triad-passive-cpu-mp-channel-1.img')
IMAGE_SHA = '07d8a7bbfd6de3d1ec0172dac561866150d31f88289d7c2ffa73091859238f5b'
MAP_SHA = '01a64f7cc22893c37bb1166e4ce4b232f55030f4c1c4c111cc6536a2cb778038'
WIM_SHA = '7b0ca63fdc05a3a7f91bb403c755189a7085f9fd543aa84a05da69e5010241a9'
DRIVERS = {'acpiex.sys': '310de61f57d4358cdf5898e8c3c83a8cea7b54c3fa58e8e0bc24d00b338d7bb7',
           'hidi2c.sys': 'b084b7bc3f638bdb4006feb56f60b1439965b48fc567ff7f71fa41977d4c1570'}
INF_SHA = '0eba60c80279fba00c801bfd644629fa8bc374051cdf5976f4d2b3326bb36ca1'
HUB = r'\Device\RESOURCE_HUB'
FIELD = runpy.run_path(str(TRI / 'gpu-smps45-state/field.py'))
need, sha = FIELD['need'], FIELD['sha']


def utf16(pe, rva, text):
    data = (text + '\0').encode('utf-16le')
    need(pe.get_data(rva, len(data)) == data, f'unexpected UTF-16 literal at {rva:#x}')
    return text


class Sites:
    """Check bounded Thumb windows in mapped code; resolve literal pool VAs via PE relocations."""
    def __init__(self, pe):
        self.pe = pe
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.highlow = {entry.rva for block in pe.DIRECTORY_ENTRY_BASERELOC for entry in block.entries
                        if entry.type == pefile.RELOCATION_TYPE['IMAGE_REL_BASED_HIGHLOW']}
        self.cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        self.cs.detail = True

    def ins(self, rva):
        sec = self.pe.get_section_by_rva(rva)
        need(sec is not None and sec.Characteristics & 0x20000000 and rva % 2 == 0,
             f'not a Thumb instruction site: {rva:#x}')
        ins = next(self.cs.disasm(self.pe.get_data(rva, 4), rva, count=1), None)
        need(ins is not None and rva + ins.size <= sec.VirtualAddress + sec.Misc_VirtualSize,
             f'Thumb decode failed at {rva:#x}')
        return ins

    def seq(self, site, instructions):
        for expected in instructions.split('; '):
            ins = self.ins(site)
            actual = ins.mnemonic.removesuffix('.w') + ' ' + ins.op_str
            need(actual == expected, f'{site:#x}: expected {expected}, decoded {actual}')
            site += ins.size

    def literal(self, site, reg, pointer=True):
        ins = self.ins(site)
        dst, src = ins.operands
        need(ins.mnemonic.removesuffix('.w') == 'ldr' and dst.type == ARM_OP_REG and
             ins.reg_name(dst.reg) == reg and src.type == ARM_OP_MEM and src.mem.base == ARM_REG_PC,
             f'not the expected literal load at {site:#x}')
        pool = ((site + 4) & ~3) + src.mem.disp
        word = self.pe.get_dword_at_rva(pool)
        need(word is not None and (pool in self.highlow) == pointer, f'literal relocation at {pool:#x}')
        return word - self.base if pointer else word

    def slot(self, load, call, reg, index):
        self.seq(load, f'ldr {reg}, [{reg}, #{index * 4:#x}]')
        self.seq(call, 'blx ' + reg)
        return {'index': index, 'load_rva': hex(load), 'call_rva': hex(call)}


def pe_metadata(pe, raw, bind_rva):
    need((pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic, pe.OPTIONAL_HEADER.Subsystem) == (0x1c4, 0x10b, 1),
         'expected native ARMNT PE32')
    vs, = pe.VS_FIXEDFILEINFO
    version = [vs.FileVersionMS >> 16, vs.FileVersionMS & 65535, vs.FileVersionLS >> 16, vs.FileVersionLS & 65535]
    need(version == [10, 0, 15035, 0], 'driver version mismatch')
    iat = {(lib.dll.lower(), item.name): item.address for lib in pe.DIRECTORY_ENTRY_IMPORT for item in lib.imports}
    need((b'wdfldr.sys', b'WdfVersionBind') in iat, 'missing WDF loader import')
    base = pe.OPTIONAL_HEADER.ImageBase
    size, lib, major, minor, build, count, table, _ = struct.unpack('<8I', pe.get_data(bind_rva, 32))
    need((size, major, minor, build, count) == (32, 1, 15, 0, 444), 'unexpected KMDF bind info')
    utf16(pe, lib - base, 'KmdfLibrary')
    # The PE security directory is a FILE OFFSET, not an RVA. Its framing is not a trust check.
    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_SECURITY']]
    cert = {'present': bool(security.Size)}
    if security.Size:
        off = security.VirtualAddress
        need(off % 8 == 0 and 8 <= security.Size <= len(raw) - off, 'certificate table extent')
        length, revision, kind = struct.unpack_from('<IHH', raw, off)
        need(((length + 7) & ~7) == security.Size and revision == 0x200 and kind == 2, 'WIN_CERTIFICATE framing')
        cert.update(file_offset=off, bytes=length, revision=hex(revision), type='PKCS_SIGNED_DATA')
    else:
        need(security.VirtualAddress == 0, 'inconsistent empty certificate table')
    return ({'sha256': sha(raw), 'bytes': len(raw), 'machine': 'ARMNT', 'pe': 'PE32', 'file_version': version,
             'wdf_loader_import': 'WdfVersionBind', 'kmdf_bind_version': [major, minor, build],
             'wdf_function_count': count, 'embedded_certificate_table': cert}, table - base, iat)


def acpiex(c, table):
    # Control-device init: copy the counted name, assign it to DeviceInit, then create the device.
    name_rva = c.literal(0x1801e, 'r1')
    name = utf16(c.pe, name_rva, HUB)
    need(c.literal(0x1802e, 'r3', False) == (len(name) * 2 | ((len(name) + 1) * 2 << 16)), 'hub name lengths')
    c.seq(0x18020, 'add r0, sp, #0x68; str r3, [sp, #0x20]; add r3, sp, #0x98; movs r2, #0x2a; '
                    'str r3, [sp, #0x24]; bl #0x1160')
    c.seq(0x18034, 'str r3, [sp, #0x28]; add r3, sp, #0x68; str r3, [sp, #0x2c]')
    need(c.literal(0x18086, 'r6') == table, 'ACPIEx WDF bind table reference')
    c.seq(0x180b0, 'ldr r3, [r6]; ldr r1, [sp, #0x18]; ldr r0, [r5]')
    allocate = c.slot(0x180b6, 0x180ba, 'r3', 25)
    c.seq(0x180bc, 'str r0, [sp, #0x14]; cmp r0, #0; beq #0x183be; ldr r3, [r6]; mov r1, r0; ldr r0, [r5]')
    c.seq(0x180ce, 'add r2, sp, #0x28')
    assign = c.slot(0x180ca, 0x180d0, 'r3', 67)
    c.seq(0x18124, 'ldr r4, [r6]')
    c.seq(0x18132, 'add r3, sp, #0x10; add r2, sp, #0x48; add r1, sp, #0x14')
    create = c.slot(0x1812e, 0x18138, 'r4', 75)
    # Separate WdfDeviceCreateSymbolicLink call gets the newly created device and DOS name.
    c.seq(0x18150, 'ldr r0, [sp, #0x10]; bl #0x12a48')
    dos_rva = c.literal(0x12a56, 'r1')
    dos = utf16(c.pe, dos_rva, r'\DosDevices\RESOURCE_HUB')
    c.seq(0x12a58, 'mov r4, r0; add r0, sp, #0x18; movs r2, #0x32; bl #0x1160')
    need(c.literal(0x12a62, 'r3', False) == (len(dos) * 2 | ((len(dos) + 1) * 2 << 16)), 'link name lengths')
    c.seq(0x12a64, 'add r2, sp, #0x10; mov r1, r4; str r3, [sp, #0x10]; add r3, sp, #0x18; str r3, [sp, #0x14]')
    need(c.literal(0x12a72, 'r3') == table, 'symbolic link WDF bind table reference')
    c.seq(0x12a74, 'ldr r3, [r3]')
    link = c.slot(0x12a76, 0x12a7a, 'r3', 80)
    return {'device_name': name, 'device_name_rva': hex(name_rva), 'dos_link_name': dos, 'dos_link_rva': hex(dos_rva),
            'wdf_calls': {'WdfControlDeviceInitAllocate': allocate, 'WdfDeviceInitAssignName': assign,
                          'WdfDeviceCreate': create, 'WdfDeviceCreateSymbolicLink': link}}


def hid_package(raw):
    need(sha(raw) == INF_SHA, 'HID INF mismatch')
    cfg = configparser.ConfigParser(interpolation=None, allow_no_value=True, inline_comment_prefixes=(';',))
    cfg.read_string(raw.decode('utf-16'))
    vendor, = cfg['Manufacturer'].values()
    section = '.'.join(s.strip() for s in vendor.split(','))
    need(section == 'Microsoft.NTarm...1', 'unexpected ARM manufacturer decoration')
    only_model, = cfg[section].values()
    install, model = [s.strip() for s in only_model.split(',')]
    need(model == r'ACPI\PNP0C50' and cfg['Version']['Class'] == 'HIDClass', 'unexpected HID model')
    service, flags, entry, _ = [s.strip() for s in cfg[install + '.NT.Services']['AddService'].split(',')]
    binary = cfg[entry]['ServiceBinary']
    need((service, int(flags, 0), binary) == ('hidi2c', 2, r'%12%\hidi2c.sys'), 'HID associated service')
    return {'path': 'Windows/INF/hidi2c.inf', 'sha256': sha(raw), 'model_section': section,
            'model_ids': [model], 'associated_service': service, 'service_binary': binary}


def hidi2c(c, table, iat):
    # Third callback argument (translated list) is distinct from the raw list in r1.
    need(c.literal(0x93c2, 'sb') == table and c.literal(0x93e8, 'r3') == (0x1bc4 | 1), 'callback registration')
    c.seq(0x93e4, 'movs r3, #0x48; str r3, [sp, #0x18]')
    c.seq(0x93f0, 'str r3, [sp, #0x2c]')  # EvtDevicePrepareHardware at +0x14.
    c.seq(0x93f4, 'add r2, sp, #0x18')
    c.seq(0x9404, 'ldr r3, [sb]')
    register = c.slot(0x9408, 0x940c, 'r3', 55)
    c.seq(0x1bcc, 'mov r8, r2; mov sb, r1')
    c.seq(0x1bfe, 'mov r2, r8; mov r1, sb; mov r7, r0; bl #0x2c88')
    c.seq(0x2c96, 'mov r4, r2; strd r4, r1, [sp, #0x20]; mov r5, r0')
    need(c.literal(0x2cb6, 'sb') == table, 'HID resource enumeration WDF bind table')
    c.seq(0x2cca, 'ldr r3, [sb]; ldr r0, [r8]; mov r1, r4')
    count = c.slot(0x2cd4, 0x2cd8, 'r3', 304)
    c.seq(0x2cea, 'cmp r4, r2; bhs #0x2d52; ldr r3, [sb]; ldr r1, [sp, #0x20]; ldr r0, [r8]')
    c.seq(0x2cfc, 'mov r2, r4')
    descriptor = c.slot(0x2cf8, 0x2cfe, 'r3', 305)
    # CM_PARTIAL_RESOURCE_DESCRIPTOR: Type, Connection.Class/Type, IdLowPart/IdHighPart.
    c.seq(0x2d00, 'ldrb r3, [r0]; cmp r3, #2; beq #0x2d34; cmp r3, #0x84; bne #0x2d4c; '
                  'ldrb r3, [r0, #4]; cmp r3, #2; bne #0x2d4c; ldrb r3, [r0, #5]; cmp r3, #1; bne #0x2d4c; '
                  'ldr r3, [r0, #8]; str r3, [r5, #0x28]; ldr r3, [r0, #0xc]; str r3, [r5, #0x2c]')
    c.seq(0x2d6a, 'ldr r4, [sb]')
    c.seq(0x2d82, 'add r3, r5, #0x20; add r2, sp, #0x48')
    create = c.slot(0x2d72, 0x2d88, 'r4', 167)
    # Both saved words form the 64-bit vararg. The path prefix is not itself a connection ID.
    c.seq(0x2dc0, 'ldr r2, [r5, #0x2c]; add r3, sp, #0x100; str r3, [sp, #0x14]; '
                  'ldr r3, [r5, #0x28]; str r2, [sp, #4]')
    fmt_id = utf16(c.pe, c.literal(0x2dca, 'r2'), '%0*I64x')
    c.seq(0x2dcc, 'str r3, [sp]; movs r3, #0x10; add r0, sp, #0xd8; movs r1, #0x22; bl #0x1ab0')
    c.seq(0x2dda, 'cmp r4, #0; blt #0x2df0')
    prefix = utf16(c.pe, c.literal(0x2dde, 'r2'), HUB + '\\')
    fmt_path = utf16(c.pe, c.literal(0x2de0, 'r1'), '%s%s')
    c.seq(0x2de2, 'add r3, sp, #0xd8; add r0, sp, #0x10; bl #0x2774')
    c.seq(0x1ad6, 'bl #0x52f4')
    c.seq(0x27c2, 'bl #0x52f4')
    va = iat[b'ntoskrnl.exe', b'_vsnwprintf']
    for site, mnemonic, part in ((0x52f4, 'movw', va & 0xffff), (0x52f8, 'movt', va >> 16)):
        ins = c.ins(site)
        reg, value = ins.operands
        need(ins.mnemonic == mnemonic and reg.type == ARM_OP_REG and ins.reg_name(reg.reg) == 'ip'
             and value.type == ARM_OP_IMM and value.imm == part, 'wrong format import thunk')
    c.seq(0x52fc, 'ldr pc, [ip]')
    # OpenByName: copy the formatted UNICODE_STRING to +0x1c, use the created target.
    c.seq(0x2e0a, 'movs r3, #0x50; str r3, [sp, #0x88]; movs r3, #2; str r3, [sp, #0x8c]; '
                  'ldr r3, [sp, #0x10]; ldr r1, [r5, #0x20]; ldr r0, [r8]; str r3, [sp, #0xa4]; '
                  'ldr r3, [sp, #0x14]; add r2, sp, #0x88; str r3, [sp, #0xa8]')
    c.seq(0x2e38, 'ldr r3, [sb]')
    opened = c.slot(0x2e3c, 0x2e40, 'r3', 168)
    return {'prepare_hardware_rva': '0x1bc4', 'list_argument': 'ResourcesTranslated (third argument)',
            'descriptor': {'check_start_rva': '0x2d00', 'id_store_end_rva': '0x2d1c', 'connection': 0x84,
                           'serial_class': 2, 'i2c_type': 1, 'id_low_offset': 8, 'id_high_offset': 12},
            'resource_hub_path': {'id_format': fmt_id, 'width': 16, 'prefix': prefix, 'join_format': fmt_path,
                     'id_format_call_rva': '0x2dd4', 'join_call_rva': '0x2de6'}, 'open_type': 'WdfIoTargetOpenByName',
            'wdf_calls': {'WdfDeviceInitSetPnpPowerEventCallbacks': register, 'WdfCmResourceListGetCount': count,
                          'WdfCmResourceListGetDescriptor': descriptor, 'WdfIoTargetCreate': create, 'WdfIoTargetOpen': opened}}


def measure(workdir: Path) -> dict:
    """Read only from the pinned combined image; scratch is private to this invocation."""
    packed = FIELD['module']('pmic_packed', TRI / 'cpu-mp-field/replay.py',
                             '1b96a9cab36fd7b91e8f6786f23130128690bdd1e3a69f4cf99865b1df402891')
    media = FIELD['module']('pmic_media', ROOT / 'windows-desktop/touch-pe/media.py',
                            'ef30b9c824208b41121a5360088d66218ca0ba5e6d9bcc28bd3f612769f4d187')
    image = ROOT / IMAGE
    p = packed.Packed(image, image.with_name('firmware.nm'))  # map and RO image geometry only; no emulator
    need((p.digest, p.map_hash) == (IMAGE_SHA, MAP_SHA), 'wrong combined RAM image or link map')
    with TemporaryDirectory(dir=workdir) as tmp:
        wim = Path(tmp) / 'boot.wim'
        media.copy_wim(media.fat_volume(image, p.disk_offset), wim)
        wim_sha = media.sha(wim)
        need(wim_sha == WIM_SHA, 'wrong nested boot WIM')
        ix = media.wim_index(wim)  # also validates boot index and number of images
        need((ix['index'], ix['architecture'], ix['build']) == (1, 'ARM', '15035'), 'wrong WIM index')
        drivers = {}
        for name, digest in DRIVERS.items():
            path = 'Windows/System32/drivers/' + name
            raw = media.wim_file(wim, path)
            need(sha(raw) == digest, 'wrong WIM driver: ' + path)
            hub = name == 'acpiex.sys'
            with pefile.PE(data=raw) as pe:
                row, table, iat = pe_metadata(pe, raw, 0xd000 if hub else 0x7000)
                need(row['embedded_certificate_table']['present'] == hub, 'embedded certificate table presence')
                row.update(path=path)
                row.update(acpiex(Sites(pe), table) if hub else hidi2c(Sites(pe), table, iat))
            drivers[name] = row
        drivers['hidi2c.sys']['inf'] = hid_package(media.wim_file(wim, 'Windows/INF/hidi2c.inf'))
    return {'image': IMAGE.as_posix(), 'image_sha256': p.digest, 'gpt_offset': p.disk_offset,
            'wim_path': 'sources/boot.wim', 'wim_sha256': wim_sha, 'index': ix, 'drivers': drivers,
            'hardware_owner_verified': False, 'hardware_binding_observed': False, 'resource_grant_observed': False,
            'target_open_executed': False, 'production_trust_verified': False}


if __name__ == '__main__':
    with TemporaryDirectory() as work:
        print(json.dumps(measure(Path(work)), indent=2, sort_keys=True))
