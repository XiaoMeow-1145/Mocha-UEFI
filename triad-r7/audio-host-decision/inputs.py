"""Read-only, exact-version inputs and a small Thumb execution environment."""
import hashlib
import os
from pathlib import Path
import struct
import subprocess
from uuid import UUID

import pefile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_PC as PC, UC_ARM_REG_SP as SP, UC_ARM_REG_LR as LR,
                               UC_ARM_REG_R0 as R0, UC_ARM_REG_R5 as R5, UC_ARM_REG_R7 as R7,
                               UC_ARM_REG_R10 as R10)

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / '.deps/windows-tools/wimlib-noble-1.14.4/sysroot/usr'
WIM = ROOT / '.deps/windows-media/15035-arm32/sources/install.wim'
PAIR = ROOT / 'build/windows-triad-r7/audio-host-proposal-1'
SHA = {
    'MMDevAPI.dll': 'ee1d4210077c5c624668c3902fe2ab4e407c9e450ce88cc7f6a2e67097611257',
    'AudioEndpointBuilder.dll': '0bdcec6adf59e367db2fcd578c7db91e93972cde4493b86334c798c8a8e67f48',
    'msvcrt.dll': 'b42cf4da66c449169b857a4bb9ba268cb55636f38302b44083b945665e4c2e68',
    'ntdll.dll': 'ee643e57276488af242de4f88a5f0098f0d2ed92f27319a493af249ca912f64b',
    'control/unsigned/MochaAud.sys': 'b51b681275787d30a96f010f8236bff1042af115aecaa990bb35065ec7af5d9d',
    'candidate/unsigned/MochaAud.sys': 'e8470763ccbbde80e55ce96f5ec24150ee2fd3b3bdf30a65901baded9ef58fb4',
    'control/MochaAud.map': '51e5e0bdfdc9f8fa523450e911fcb22be4fda74a91ed2c8ad455ed594b8bd1d6',
    'candidate/MochaAud.map': 'cc36bc26e4c807fa5bb96ed50cc9374a766f0089ba1af99ee59d7489692b7260',
}
RANGE_HASH = '3da7b2b0fd4c9153547d33cf06f3668404db63f1b0df6c55e574297b4c605aba'
PIN = UUID('8c134960-51ad-11cf-878a-94f801c10000').bytes_le
AUDIO = UUID('73647561-0000-0010-8000-00aa00389b71').bytes_le
PCM = UUID('00000001-0000-0010-8000-00aa00389b71').bytes_le
WFX = UUID('05589f81-c356-11ce-bf01-00aa0055595a').bytes_le
RW = UC_PROT_READ | UC_PROT_WRITE
RX = UC_PROT_READ | UC_PROT_EXEC
DATA, STACK, STOP = 0x21000000, 0x22000000, 0x23000000
TOP = STACK + 0xf000
SUCCESS, NO_MATCH, NOT_SUPPORTED, OVERFLOW = 0, 0xc0000272, 0xc00000bb, 0x80000005


def eq(actual, expected, what):
    if actual != expected:
        raise AssertionError(f'{what}: expected {expected!r}, got {actual!r}')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dll(name):
    env = dict(os.environ, LC_ALL='C.UTF-8', WIMLIB_IMAGEX_IGNORE_CASE='1',
               LD_LIBRARY_PATH=str(TOOLS / 'lib/x86_64-linux-gnu'))
    raw = subprocess.check_output([TOOLS / 'bin/wimlib-imagex', 'extract', WIM, '1',
                                   '/Windows/System32/' + name, '--no-globs', '--to-stdout'], env=env)
    return Image(name, raw)


class Image:
    def __init__(self, name, raw):
        eq(digest(raw), SHA[name], name + ' SHA256')
        with pefile.PE(data=raw) as pe:
            self.base = pe.OPTIONAL_HEADER.ImageBase
            self.size = pe.OPTIONAL_HEADER.SizeOfImage
            self.image = pe.get_memory_mapped_image()
            eq((pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic), (0x1c4, 0x10b), name + ' ARMNT PE32')
            if name.endswith('.dll'):
                vi = pe.VS_FIXEDFILEINFO[0]
                eq((vi.FileVersionMS, vi.FileVersionLS), ((7 if name == 'msvcrt.dll' else 10) << 16,
                   15035 << 16), name + ' file version')
            self.sections = [(s.VirtualAddress, (max(s.Misc_VirtualSize, s.SizeOfRawData) + 4095) & ~4095,
                              s.Characteristics) for s in pe.sections]
            self.imports = {sym.name: sym.address for entry in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []) +
                            getattr(pe, 'DIRECTORY_ENTRY_DELAY_IMPORT', []) for sym in entry.imports if sym.name}
            self.exports = {s.name: self.base + s.address for s in
                            getattr(getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None), 'symbols', [])
                            if s.name and not s.forwarder}

    def map(self, cpu):
        cpu.mem_map(self.base, self.size, UC_PROT_READ)
        cpu.mem_write(self.base, self.image)
        for rva, size, flags in self.sections:
            if size:
                perm = sum(p for f, p in ((0x40000000, UC_PROT_READ), (0x80000000, UC_PROT_WRITE),
                                          (0x20000000, UC_PROT_EXEC)) if flags & f)
                cpu.mem_protect(self.base + rva, size, perm)

    def words(self, rva, count=1):
        return struct.unpack_from('<' + 'I'*count, self.image, rva)


def words(cpu, addr, count=1):
    return struct.unpack('<' + 'I'*count, cpu.mem_read(addr, 4*count))


def put(cpu, addr, *values):
    cpu.mem_write(addr, struct.pack('<' + 'I'*len(values), *values))


def machine(*images):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for image in images:
        image.map(cpu)
    cpu.mem_map(DATA, 0x10000, RW)
    cpu.mem_map(STACK, 0x10000, RW)
    cpu.mem_map(STOP, 0x1000, RX)
    cpu.reg_write(SP, TOP)
    cpu.reg_write(LR, STOP | 1)
    return cpu


def execute(cpu, entry, until=STOP):
    cpu.emu_start(entry | 1, until, count=50000)
    eq(cpu.reg_read(PC), until, 'instruction budget / return address')


def linked_range(which):
    binary, linkmap = which + '/unsigned/MochaAud.sys', which + '/MochaAud.map'
    driver = Image(binary, (PAIR / binary).read_bytes())
    raw_map = (PAIR / linkmap).read_bytes()
    eq(digest(raw_map), SHA[linkmap], linkmap + ' SHA256')
    addresses = [int(row[2], 16) for line in raw_map.decode('ascii').splitlines()
                 if len(row := line.split()) >= 4 and row[1] == '?WaveFilter@@3UPCFILTER_DESCRIPTOR@@A']
    eq(len(addresses), 1, 'unique linked WaveFilter')
    # Follow the map's WaveFilter -> host pin 0 -> range-pointer array -> range.
    stride, count, desc_va = driver.words(addresses[0] - driver.base + 8, 3)
    eq((stride, count), (64, 2), 'linked WaveFilter')
    pc = driver.words(desc_va - driver.base, 16)
    eq((pc[8], pc[10], pc[11]), (1, 1, 1), 'one Wave IN/SINK host-pin range')
    rva = driver.words(pc[9] - driver.base)[0] - driver.base
    size, = driver.words(rva)
    raw = driver.image[rva:rva+size]
    eq((size, digest(raw)), (88, RANGE_HASH), 'linked KSDATARANGE_AUDIO')
    eq(raw[16:64], AUDIO + PCM + WFX, 'linked type triple')
    eq(struct.unpack_from('<5I', raw, 64), (2, 16, 16, 48000, 48000), 'linked PCM limits')
    return raw


def builder_header(builder):
    # Just the normal member stores, not the builder loop, COM route or endpoint service.
    cpu = machine(builder)
    frame = DATA + 0x200
    tag, = struct.unpack_from('<H', builder.image, 0xe47c)
    eq(tag, 1, 'first builder wave tag')
    cpu.reg_write(R5, DATA)
    cpu.reg_write(R7, frame)
    cpu.reg_write(R10, tag)
    execute(cpu, builder.base + 0x19b5a, builder.base + 0x19b96)
    header = bytes(cpu.mem_read(frame + 0x38, 64))
    eq(header, struct.pack('<4I', 64, 0, 0, 0) + AUDIO + PCM + WFX, 'builder PCM header on zeroed frame')
    return header


def translate(ntdll):
    addr = ntdll.exports[b'RtlNtStatusToDosError']
    eq(addr - ntdll.base, 0x247b1, 'held status export')
    cpu = machine(ntdll)
    teb = DATA + 0x4000
    cpu.cpr_write(15, 0, 13, 0, 2, 0, False, teb)
    result = {}
    for nt, want in ((SUCCESS, 0), (NO_MATCH, 1169), (NOT_SUPPORTED, 50), (OVERFLOW, 234)):
        put(cpu, teb + 0xbf4, 0xaaaaaaaa)
        cpu.reg_write(R0, nt)
        cpu.reg_write(LR, STOP | 1)
        execute(cpu, addr)
        eq(words(cpu, teb + 0xbf4)[0], nt, 'thread status store from held ntdll')
        eq(cpu.reg_read(SP), TOP, 'translation stack')
        result[nt] = cpu.reg_read(R0)
        eq(result[nt], want, 'Win32 translation for ' + hex(nt))
    return result
