#!/usr/bin/python3
"""Check an ARMNT package against original 15035 WIM files and execute its HID parser."""
import argparse
import hashlib
from pathlib import Path
import re
import struct
import sys
import tempfile

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_MEM, ARM_REG_PC
import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                               UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
                               UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC)

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parents[1]
BUILD = HERE / '.build'
STEM = 'MochaTouchVhf'
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'windows-desktop'))
import deploy_media as media


def require(condition, message):
    if not condition:
        raise ValueError(message)


def symbols(path):
    return {name: int(address, 16) for name, address in re.findall(
        r'^ [\da-f]{4}:[\da-f]{8}\s+(\w+)\s+([\da-f]{8})\b', path.read_text(), re.M | re.I)}


def export_names(pe):
    return {s.name.decode(): s.address for s in pe.DIRECTORY_ENTRY_EXPORT.symbols if s.name}


def check_inf(raw, sections, name):
    text = raw.decode('utf-16' if raw.startswith(b'\xff\xfe') else 'ascii')
    contents = {}
    section = ''
    for line in text.splitlines():
        line = re.sub(r'[ \t]', '', line.partition(';')[0]).lower()
        if line.startswith('[') and line.endswith(']'):
            section = line[1:-1]
        elif line:
            contents.setdefault(section, set()).add(line)
    for section, entries in sections.items():
        for entry in entries:
            require(entry in contents.get(section, set()), f'{name} lacks [{section}] {entry}')


def check_vhf_create(driver, names, vhf):
    # The public VHF DDI is statically linked. Check both sides of its private
    # create packet against the identified Microsoft library and target build.
    disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    disasm.detail = True

    def instruction(pe, rva):
        return next(disasm.disasm(pe.get_data(rva, 4), rva, count=1))

    def literal(pe, rva):
        operand = instruction(pe, rva).operands[1]
        require(operand.type == ARM_OP_MEM and operand.mem.base == ARM_REG_PC, 'expected Thumb literal load')
        return pe.get_dword_at_rva(((rva + 4) & ~3) + operand.mem.disp)

    def expect(pe, rva, name, operands):
        insn = instruction(pe, rva)
        require((insn.mnemonic, insn.op_str) == (name, operands), f'unexpected VHF operation at {rva:#x}')

    create = names['VhfCreate'] - driver.OPTIONAL_HEADER.ImageBase
    build_ioctl = next(s.address for d in driver.DIRECTORY_ENTRY_IMPORT for s in d.imports
                       if s.name == b'IoBuildDeviceIoControlRequest')
    require(literal(driver, create + 0x1d6) == build_ioctl, 'wrong create IRP factory')
    require(literal(driver, create + 0x1e0) == 0xb0324, 'wrong create IOCTL')
    expect(driver, create + 0x1da, 'movs', 'r3, #0x10')  # OutputBufferLength
    expect(driver, create + 0x1e8, 'movs', 'r3, #0x38')  # InputBufferLength
    require(literal(vhf, 0x1cc4) + 2 == 0xb0324, '15035 create IOCTL mismatch')
    expect(vhf, 0x1ccc, 'adds', 'r4, r3, #2')
    expect(vhf, 0x1cd0, 'beq', '#0x1da0')
    expect(vhf, 0x1dac, 'bl', '#0x750c')
    expect(vhf, 0x7532, 'movs', 'r2, #0x38')  # WdfRequestRetrieveInputBuffer
    expect(vhf, 0x75c6, 'movs', 'r2, #0x10')  # WdfRequestRetrieveOutputBuffer
    print('VhfCreate and 15035 vhf.sys agree on IOCTL 0xb0324, 56-byte input and 16-byte output.')


def check_efi_status(hal, kernel):
    # These RVAs are for original 15035 ARMNT components identified above.
    # Each leaf routine converts a 32-bit EFI_STATUS received in R0.
    cases = [(0, 0), (2, 0xc000000d), (3, 0xc00000bb), (5, 0xc0000023),
             (6, 0xc00000a3), (7, 0xc0000185), (14, 0xc0000100), (18, 0xc00000b5)]
    for image, entry, alt in [(hal, 0xfe54, {}), (kernel, 0x36f244, {6: 0xc0000225, 18: 0x102})]:
        base = image.OPTIONAL_HEADER.ImageBase
        cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        cpu.mem_map(base, image.OPTIONAL_HEADER.SizeOfImage)
        cpu.mem_write(base, image.get_memory_mapped_image())
        scratch = 0x1000000
        cpu.mem_map(scratch, 0x2000)
        stop = scratch + 0x100
        for code, expected in cases:
            cpu.reg_write(UC_ARM_REG_SP, scratch + 0x1f00)
            cpu.reg_write(UC_ARM_REG_LR, stop | 1)
            cpu.reg_write(UC_ARM_REG_R0, (0x80000000 | code) if code else 0)
            cpu.emu_start((base + entry) | 1, stop, count=2048)
            actual = cpu.reg_read(UC_ARM_REG_R0)
            require(cpu.reg_read(UC_ARM_REG_PC) == stop and actual == alt.get(code, expected),
                    f'15035 EFI converter {entry:#x} returned {actual:#x} for EFI status {code}')
    print('Original HAL/NT EFI status conversion verified for success, busy, missing, timeout and errors.')


class ArmParser:
    """Run the two supplied PE images with real ARM code and a small kernel pool shim."""

    def __init__(self, parser, driver, names):
        self.cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.cpu.reg_write(UC_ARM_REG_C1_C0_2, 0xf << 20)
        self.cpu.reg_write(UC_ARM_REG_FPEXC, 1 << 30)
        for pe in (parser, driver):
            base = pe.OPTIONAL_HEADER.ImageBase
            self.cpu.mem_map(base, pe.OPTIONAL_HEADER.SizeOfImage)
            self.cpu.mem_write(base, pe.get_memory_mapped_image())
        self.functions = dict(names)
        self.functions.update({name: parser.OPTIONAL_HEADER.ImageBase + rva
                               for name, rva in export_names(parser).items()})
        self.work = 0x1000000
        self.stack = self.work + 0x1f000
        self.heap = self.work + 0x20000
        self.traps = self.work + 0x40000
        self.cpu.mem_map(self.work, 0x41000)
        self.allocations = set()
        for entry in parser.DIRECTORY_ENTRY_IMPORT:
            for symbol in entry.imports:
                name = symbol.name.decode()
                require(name in ('ExAllocatePoolWithTag', 'ExFreePool'), 'unhandled HID parser import ' + name)
                trap = self.traps + (4 if name == 'ExFreePool' else 0)
                self.cpu.mem_write(symbol.address, struct.pack('<I', trap | 1))
                self.cpu.mem_write(trap, bytes.fromhex('7047'))  # Thumb bx lr
                self.cpu.hook_add(UC_HOOK_CODE, self.pool, name, begin=trap, end=trap)

    def pool(self, cpu, addr, size, name):
        if name == 'ExFreePool':
            self.allocations.remove(cpu.reg_read(UC_ARM_REG_R0))
            return
        length = cpu.reg_read(UC_ARM_REG_R1)
        ptr = self.heap
        self.heap += (length + 15) & ~15
        require(length and self.heap <= self.traps, 'unexpected HID parser allocation')
        self.allocations.add(ptr)
        cpu.reg_write(UC_ARM_REG_R0, ptr)

    def call(self, name, *args):
        for reg, val in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
            self.cpu.reg_write(reg, val)
        if len(args) > 4:
            self.cpu.mem_write(self.stack, struct.pack('<' + 'I' * (len(args) - 4), *args[4:]))
        stop = self.traps + 16
        self.cpu.reg_write(UC_ARM_REG_SP, self.stack)
        self.cpu.reg_write(UC_ARM_REG_LR, stop | 1)
        self.cpu.emu_start(self.functions[name] | 1, stop, count=300000)
        require(self.cpu.reg_read(UC_ARM_REG_PC) == stop, name + ' did not return')
        return self.cpu.reg_read(UC_ARM_REG_R0)

    def read(self, address, fmt):
        return struct.unpack('<' + fmt, self.cpu.mem_read(address, struct.calcsize('<' + fmt)))

    def hid_reports(self):
        desc, caps, report, result, usages = (self.work + n * 0x100 for n in range(5))
        length, = self.read(self.functions['mocha_report_descriptor_size'], 'I')
        status = self.call('HidP_GetCollectionDescription', self.functions['mocha_report_descriptor'], length, 0, desc)
        require(status == 0, f'HidP_GetCollectionDescription failed {status:#x}')
        collection, count, ids, id_count = self.read(desc, '4I')
        require(count == 1 and id_count == 2, 'unexpected collection or report count')
        require(self.read(collection, 'HHB') == (0x0d, 4, 1), 'not a digitizer touchscreen')
        lengths = self.read(collection + 20, '3H')
        require(lengths == (10, 0, 2), 'incorrect collection report sizes')
        items = {self.read(ids + 8 * i, 'BBHHH') for i in range(id_count)}
        require(items == {(1, 1, 10, 0, 0), (2, 1, 0, 0, 2)}, f'unexpected HID reports {items}')
        ppd, = self.read(collection + 28, 'I')
        hid_success = 0x110000
        require(self.call('HidP_GetCaps', ppd, caps) == hid_success, 'HidP_GetCaps failed')
        require(self.read(caps, '5H') == (4, 0x0d, *lengths), 'HID caps mismatch')

        def usage(report_type, page, code, size):
            status = self.call('HidP_GetUsageValue', report_type, page, 0, code, result, ppd, report, size)
            require(status == hid_success, f'HidP_GetUsageValue({page:#x}, {code:#x}) returned {status:#x}')
            return self.read(result, 'I')[0]

        for action, x, y, scan in [(0, 80, 120, 0xfffe), (1, 32000, 15100, 5), (2, 32000, 15100, 201)]:
            self.call('mocha_make_report', report, action, x, y, scan)
            self.cpu.mem_write(result, struct.pack('<I', 8))
            status = self.call('HidP_GetUsages', 0, 0x0d, 0, usages, result, ppd, report, 10)
            require(status == hid_success, 'HidP_GetUsages failed')
            count, = self.read(result, 'I')
            require(count == (action != 2) and (not count or self.read(usages, 'H') == (0x42,)), 'wrong tip')
            require((usage(0, 1, 0x30, 10), usage(0, 1, 0x31, 10)) == (x, y), 'wrong X/Y')
            require(usage(0, 0x0d, 0x51, 10) == 0 and usage(0, 0x0d, 0x56, 10) == scan, 'wrong ID/scan time')
            require(usage(0, 0x0d, 0x54, 10) == 1, 'wrong contact count')
        require(self.call('mocha_get_feature', 2, report, 2) == 1, 'feature report failed')
        require(self.read(report, 'BB') == (2, 1) and usage(2, 0x0d, 0x55, 2) == 1,
                'wrong report ID or maximum contacts')
        self.call('HidP_FreeCollectionDescription', desc)
        require(not self.allocations, 'HID parser pool objects remained after free')
        print(f'15035 HID parser accepted the {length}-byte linked descriptor, input ID 1 (10 B), feature ID 2 (2 B), actual ARM down/drag/lift reports and coordinates.')


def main():
    arg = argparse.ArgumentParser(description=__doc__)
    arg.add_argument('--wim', type=Path, default=ROOT / '.deps/windows-media/15035-arm32/sources/install.wim')
    arg.add_argument('--index', type=int, default=1)
    arg.add_argument('--package-dir', type=Path, default=BUILD / '15035',
                     help='directory containing the 15035 signed or unsigned SYS and INF')
    args = arg.parse_args()
    info = next(i for i in media.image_info([args.wim]) if i['index'] == args.index)
    require(info['arch'] == '5' and info['version'] == '10.0.15035.0', 'wrong target architecture or OS build')
    print(args.wim.name, args.index, info['name'], info['version'], 'ARM')

    def extract(path):
        return media.run('wimlib-imagex', 'extract', args.wim, args.index, 'Windows/' + path, '--to-stdout').stdout

    driver = pefile.PE(str(args.package_dir / (STEM + '.sys')))
    require((driver.FILE_HEADER.Machine, driver.OPTIONAL_HEADER.Magic, driver.OPTIONAL_HEADER.Subsystem) ==
            (0x1c4, 0x10b, 1), 'expected an ARMNT native PE32 driver')
    names = symbols(BUILD / (STEM + '-15035.map'))
    imagebase = driver.OPTIONAL_HEADER.ImageBase
    binding = struct.unpack('<8I', driver.get_data(names['WdfBindInfo'] - imagebase, 32))
    require(binding[0] == 32 and binding[2:7] == (1, 21, 0, 448, names['WdfFunctions_01021']), 'invalid KMDF client binding')
    require(driver.get_data(binding[1] - imagebase, 24).decode('utf-16le') == 'KmdfLibrary\0', 'wrong bound WDF library')
    components = {}
    for filename in ('ntoskrnl.exe', 'hal.dll', 'WdfLdr.sys', 'Wdf01000.sys', 'vhf.sys', 'hidclass.sys', 'hidparse.sys', 'mshidkmdf.sys'):
        name = filename.lower()
        raw = extract('System32/' + ('drivers/' if name.endswith('.sys') else '') + filename)
        pe = pefile.PE(data=raw)
        require(pe.FILE_HEADER.Machine == 0x1c4, name + ' is not ARMNT')
        fixed = pe.VS_FIXEDFILEINFO[0]
        vers = (fixed.FileVersionMS >> 16, fixed.FileVersionMS & 65535, fixed.FileVersionLS >> 16, fixed.FileVersionLS & 65535)
        expected = (1, 21, 15035, 0) if name.startswith('wdf') else (10, 0, 15035, 0)
        require(vers == expected, f'{name} version {vers}')
        components[name] = pe
        print(name, '.'.join(map(str, vers)), hashlib.sha256(raw).hexdigest())
    total = 0
    for dll in driver.DIRECTORY_ENTRY_IMPORT:
        name = dll.dll.decode().lower()
        exports = export_names(components[name])
        for imp in dll.imports:
            require(imp.name and imp.name.decode() in exports, f'{name} lacks {imp.name}')
            total += 1
    require('HidRegisterMinidriver' in export_names(components['hidclass.sys']), 'missing HIDCLASS registration')
    package_inf = args.package_dir / (STEM + '.inf')
    check_inf(package_inf.read_bytes(), {
        'version': ['class=system', 'driverver=06/02/2024,0.2.1.0', 'catalogfile=mochatouchvhf.cat'],
        'manufacturer': ['%provider%=models,ntarm.10.0...15035'],
        'models.ntarm.10.0...15035': [r'%device%=install,acpi\mcha0001', r'%device%=install,root\mcha0001'],
        'install.nt.hw': ['addreg=vhffilter'],
        'vhffilter': ['hkr,,lowerfilters,0x00010008,"vhf"'],
        'install.nt.services': ['addservice=mochatouchvhf,0x00000002,driverservice'],
        'driverservice': ['servicetype=1', 'starttype=3', r'servicebinary=%12%\mochatouchvhf.sys'],
        'install.nt.wdf': ['kmdfservice=mochatouchvhf,kmdfsection'],
        'kmdfsection': ['kmdflibraryversion=1.21'],
    }, package_inf.name)
    inbox_version = ['driverver=06/21/2006,10.0.15035.0']
    check_inf(extract('INF/hidvhf.inf'), {
        'version': inbox_version,
        'microsoft.ntarm': ['%vhfdevice%=vhfdevice,hid_device_system_vhf'],
        'vhfdevice.nt.services': ['addservice=mshidkmdf,%spsvcinst_assocservice%,mshidkmdf_service_inst'],
    }, 'hidvhf.inf')
    check_inf(extract('INF/input.inf'), {
        'version': inbox_version,
        'standard.ntarm': ['%hid_device_touch_screen%=hid_raw_inst,,hid_device_up:000d_u:0004'],
    }, 'input.inf')
    with tempfile.TemporaryDirectory(dir=BUILD) as scratch:
        system = Path(scratch) / 'SYSTEM'
        system.write_bytes(extract('System32/config/SYSTEM'))
        hive = media.hivex_module().Hivex(str(system), write=False)
        cs = media.hive_value(hive, 'Select', 'Default')
        for service, start in [('vhf', 3), ('Wdf01000', 0), ('mshidkmdf', 3)]:
            path = f'ControlSet{cs:03}\\Services\\{service}'
            require(media.hive_value(hive, path, 'Type') == 1 and media.hive_value(hive, path, 'Start') == start,
                    service + ' service is not available')
    print(f'All {total} imported kernel APIs resolve. KMDF client 1.21, 448 function slots. VHF, HIDCLASS and the ARM touchscreen INF path are present.')
    check_efi_status(components['hal.dll'], components['ntoskrnl.exe'])
    check_vhf_create(driver, names, components['vhf.sys'])
    ArmParser(components['hidparse.sys'], driver, names).hid_reports()


if __name__ == '__main__':
    main()
