#!/usr/bin/env python3
"""Read-only replay of the frozen MochaAud pin-wise jack property callbacks."""
import argparse
import hashlib
from pathlib import Path
import struct
import sys
from uuid import UUID
from zipfile import ZipFile

import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm_const import UC_ARM_REG_FPEXC, UC_ARM_REG_R0, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP

ROOT = Path(__file__).resolve().parents[2]
RELEASE = ROOT / 'build/windows-avwifi-15035-r6-delta/r6-avwifi-8e2ed51f-r1/Mocha-R6-AVWiFi-Update.zip'
SYS_SHA = '69cf582bc674a4eb300e8fc21f48067aa5fb93f8efed364f787e62a17f78d07d'
JACK = UUID('4509f757-2d46-4637-8e62-ce7db944f57b')
CATEGORIES = [UUID('6994ad04-93ef-11d0-a3cc-00a0c9223196'), UUID('dff21ce1-f70f-11d0-b917-00a0c9223196')]
# KSDATARANGE for both topology pins: AUDIO / ANALOG / NONE.
ANALOG_FORMAT = (UUID('73647561-0000-0010-8000-00aa00389b71'), UUID('6dba3190-67bd-11cf-a0f7-0020afd156e4'),
                 UUID('0f6417d6-c318-11d0-a43f-00a0c9223196'))
GET, BASIC, INVALID_DEVICE_REQUEST = 1, 0x200, 0xC0000010
SCRATCH = 0x1000000


def require(ok, message):
    if not ok:
        raise ValueError(message)


class DriverImage:
    def __init__(self, blob):
        self.pe = pefile.PE(data=blob)
        require(self.pe.FILE_HEADER.Machine == 0x1c4 and self.pe.OPTIONAL_HEADER.Magic == 0x10b,
                'expected ARMNT PE32')
        require(self.pe.OPTIONAL_HEADER.Subsystem == 1, 'expected native subsystem')
        self.base = self.pe.OPTIONAL_HEADER.ImageBase
        self.image = self.pe.get_memory_mapped_image()

    def checked_rva(self, addr, size, *, executable=False):
        rva = addr - self.base
        sec = self.pe.get_section_by_rva(rva)
        require(sec is not None and 0 <= rva <= len(self.image) - size,
                f'address outside image: 0x{addr:x}')
        backed = min(sec.SizeOfRawData, sec.Misc_VirtualSize or sec.SizeOfRawData)
        require(sec.VirtualAddress <= rva and rva + size <= sec.VirtualAddress + backed,
                f'not wholly in initialized section: 0x{addr:x}+{size}')
        require(sec.Characteristics & (0x20000000 if executable else 0x40000000),
                f'wrong section permissions: 0x{addr:x}')
        return rva

    def words(self, addr, n):
        require(addr % 4 == 0, f'unaligned table: 0x{addr:x}')
        return struct.unpack_from(f'<{n}I', self.image, self.checked_rva(addr, n * 4))

    def guid(self, addr):
        offset = self.checked_rva(addr, 16)
        return UUID(bytes_le=self.image[offset:offset+16])

    def bindings_at(self, topology):
        filt = self.words(topology, 12)
        require(filt[0] == 0 and filt[2:4] == (64, 2) and filt[5:9] == (16, 0, 0, 1)
                and filt[10:] == (0, 0), 'unexpected topology filter descriptor')
        require(self.words(filt[9], 4) == (0xffffffff, 0, 0xffffffff, 1), 'unexpected topology route')
        for pin in (0, 1):
            p = self.words(filt[4] + pin * filt[2], 16)
            require(p[:9] == (0,) * 8 + (1,) and p[10:12] == (pin + 1, 0) and p[13:] == (0, 0, 0)
                    and self.guid(p[12]) == CATEGORIES[pin], f'unexpected topology pin {pin}')
            analog, = self.words(p[9], 1)
            require(self.words(analog, 4) == (64, 0, 0, 0)
                    and tuple(self.guid(analog + k) for k in (16, 32, 48)) == ANALOG_FORMAT,
                    f'unexpected data range on pin {pin}')
        automation = self.words(filt[1], 10)
        stride, count, items = automation[:3]
        require((stride, count) == (16, 2) and automation[3:] == (0,) * 7,
                'unexpected topology automation table')
        for index in range(count):
            item = items + index * stride
            guid, prop, flags, target = self.words(item, 4)
            require(self.guid(guid) == JACK and prop == index + 1 and flags == (BASIC | GET), 'wrong jack entry')
            require(target & 1, 'expected Thumb callback')
            self.checked_rva(target & ~1, 2, executable=True)
            yield prop, item, target

    def machine(self):
        u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        u.reg_write(UC_ARM_REG_FPEXC, 1 << 30)  # Linked ARM memcpy can use VFP registers.
        image_size = self.pe.OPTIONAL_HEADER.SizeOfImage
        u.mem_map(self.base, image_size, UC_PROT_READ)
        u.mem_write(self.base, self.image)
        for sec in self.pe.sections:
            size = (max(sec.Misc_VirtualSize, sec.SizeOfRawData) + 4095) & ~4095
            start = sec.VirtualAddress
            if not size:
                continue
            require(start % 4096 == 0 and start + size <= image_size, 'unaligned/out-of-bounds PE section')
            perms = sum(flag for bit, flag in ((0x40000000, UC_PROT_READ), (0x80000000, UC_PROT_WRITE),
                                              (0x20000000, UC_PROT_EXEC)) if sec.Characteristics & bit)
            require(not (perms & UC_PROT_WRITE and perms & UC_PROT_EXEC), 'refuse writable code')
            # The linked ARM copy routine caches its dispatch choice in .data.
            u.mem_protect(self.base + start, size, perms)
        return u

    def call(self, item, target, pin, verb, capacity, *, instance_size=8, source_code=None,
             initial=b'', null_value=False):
        require(len(initial) <= capacity <= 192 and 0 <= instance_size <= 8, 'request exceeds replay scratch buffers')
        u = self.machine()
        if source_code is not None:
            # Optional freestanding Thumb callback, outside the unchanged PE mapping.
            base = 0x800000
            u.mem_map(base, (len(source_code) + 4095) & ~4095, UC_PROT_READ | UC_PROT_EXEC)
            u.mem_write(base, source_code)
            target = base | 1
        u.mem_map(SCRATCH, 8192, UC_PROT_READ | UC_PROT_WRITE)
        instance, value = SCRATCH + 128, SCRATCH + 256
        # ARM32 PCPROPERTY_REQUEST tail starting at PropertyItem; KSP_PIN instance is PinId + Reserved.
        u.mem_write(SCRATCH + 8, struct.pack('<7I', 0xffffffff, item, verb, instance_size,
                                             instance if pin is not None else 0, capacity, value if capacity and not null_value else 0))
        if pin is not None:
            u.mem_write(instance, struct.pack('<2I', pin, 0))
        sentinel = bytes([0xa5]) * 200
        u.mem_write(value - 8, sentinel[:8] + initial + sentinel[len(initial):])
        u.reg_write(UC_ARM_REG_SP, SCRATCH + 8192 - 8)
        u.reg_write(UC_ARM_REG_LR, self.base | 1)
        u.reg_write(UC_ARM_REG_R0, SCRATCH)
        u.emu_start(target, self.base, count=2048)
        require(u.reg_read(UC_ARM_REG_PC) == self.base, 'callback did not return')
        status = u.reg_read(UC_ARM_REG_R0)
        size = struct.unpack('<I', u.mem_read(SCRATCH + 28, 4))[0]
        buf = bytes(u.mem_read(value, len(sentinel)))
        require(bytes(u.mem_read(value - 8, 8)) == sentinel[:8], 'callback wrote before output')
        require(buf[capacity:] == sentinel[capacity:], 'callback wrote beyond supplied length')
        return status, size, buf[:capacity]


class Frozen(DriverImage):
    def __init__(self):
        with ZipFile(RELEASE) as z:
            blob = z.read('drivers/audio/MochaAud.sys')
        require(hashlib.sha256(blob).hexdigest() == SYS_SHA, 'wrong release driver')
        super().__init__(blob)

    def jack_items(self):
        # Known TopologyFilter RVA applies ONLY to the hash-pinned signed release.
        return self.bindings_at(self.base + 0x8030)


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--require-consistent', action='store_true', help='return 1 for the reproduced contract failure')
    args = parser.parse_args()
    driver = Frozen()
    failures = []
    nodata = {1: (36, 1, 3, 0, 7, 14, 1, 1, 1), 2: (16, 1, 0, 0)}
    print('MochaAud.sys SHA256', SYS_SHA)
    for prop, item, target in driver.jack_items():
        expected = struct.pack(f'<{len(nodata[prop])}I', *nodata[prop])
        for pin in (0, 1):
            rc, size, basic = driver.call(item, target, pin, BASIC, 4)
            flags, = struct.unpack('<I', basic)
            get_rc, get_size, data = driver.call(item, target, pin, GET, len(expected))
            require((rc, size, flags) == (0, 4, BASIC | GET), 'unexpected frozen BASICSUPPORT response')
            if pin == 1:
                require((get_rc, get_size, data) == (0, len(expected), expected), 'physical speaker GET changed')
            else:
                require(get_rc == INVALID_DEVICE_REQUEST and data == bytes([0xa5])*len(expected), 'non-jack GET changed')
            mismatch = bool(flags & GET) != (get_rc == 0)
            if mismatch:
                failures.append((prop, pin))
            print(f'JACK_DESCRIPTION{str(prop) if prop != 1 else ""} callback RVA 0x{(target & ~1)-driver.base:x} pin {pin}: '
                  f'BASICSUPPORT flags=0x{flags:03x}, GET NTSTATUS=0x{get_rc:08x} '
                  f'({"false GET advertisement" if mismatch else "consistent physical-speaker control"})')
    require(failures == [(1, 0), (2, 0)], 'defect classification failed to distinguish the controls')
    return int(args.require_consistent and bool(failures))


if __name__ == '__main__':
    sys.exit(run())
