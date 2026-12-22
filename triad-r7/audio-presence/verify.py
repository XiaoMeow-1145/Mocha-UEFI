#!/usr/bin/python3
"""Check only fixed audio presence branches in two hash-pinned ARM32 DLLs. No guest execution or disk extraction."""
import hashlib
from pathlib import Path
import runpy
import struct
import uuid

import capstone
import pefile

AUDIT = runpy.run_path(str(Path(__file__).resolve().parents[1] / 'audio-provider-audit/verify.py'))
PINS = {'MMDevAPI.dll': 'ee1d4210077c5c624668c3902fe2ab4e407c9e450ce88cc7f6a2e67097611257',
        'AudioEndpointBuilder.dll': '0bdcec6adf59e367db2fcd578c7db91e93972cde4493b86334c798c8a8e67f48'}


def check(value, expected, what):
    if value != expected:
        raise ValueError(f'{what}: expected {expected!r}, got {value!r}')


class AudioBinary:
    def __init__(self, name):
        self.name = name
        raw = AUDIT['wim']('extract', AUDIT['PE'], '/Windows/System32/' + name, '--no-globs', '--to-stdout')
        check(hashlib.sha256(raw).hexdigest(), PINS[name], name + ' SHA256')
        with pefile.PE(data=raw) as pe:
            check((pe.FILE_HEADER.Machine, pe.OPTIONAL_HEADER.Magic), (0x1c4, 0x10b), name + ' ARMNT PE32')
            version = pe.VS_FIXEDFILEINFO[0]
            check((version.FileVersionMS, version.FileVersionLS), (10 << 16, 15035 << 16), name + ' version')
            self.image = pe.get_memory_mapped_image()
            self.base = pe.OPTIONAL_HEADER.ImageBase
            self.iat = {s.address - self.base: s.name for mod in pe.DIRECTORY_ENTRY_IMPORT for s in mod.imports}
        self.thumb = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
        print(f'{name} 10.0.15035.0 ARMNT SHA256={PINS[name]}')

    def seq(self, addr, instructions):
        # No scanning/guessing: compare consecutive complete instructions at known RVAs.
        expected = instructions.split('; ')
        seq = list(self.thumb.disasm(self.image[addr:addr+4*len(expected)], addr, count=len(expected)))
        check(len(seq), len(expected), f'{self.name} decoded count 0x{addr:x}')
        for ins, want in zip(seq, expected):
            check(ins.mnemonic + ' ' + ins.op_str, want, f'{self.name} RVA 0x{ins.address:x}')

    def u32(self, addr):
        return struct.unpack_from('<I', self.image, addr)[0]

    def wide(self, addr, expected):
        data = (expected + '\0').encode('utf-16-le')
        check(self.image[addr:addr+len(data)], data, f'{self.name} string 0x{addr:x}')

    def guid(self, addr, expected):
        check(str(uuid.UUID(bytes_le=self.image[addr:addr+16])), expected, f'{self.name} GUID 0x{addr:x}')


def mmdevice():
    b = AudioBinary('MMDevAPI.dll')
    for table in (0x1440, 0x14a4):
        check(b.u32(table + 0x18) - b.base, 0x19ea1, 'local IMMDevice::GetState Thumb address')
    b.guid(0x311c, 'd666063f-1587-4e43-81f1-b948e807363f')  # IMMDevice
    b.guid(0x314c, 'eecca8a7-a629-4dba-9f23-20f6db42d990')
    b.seq(0x19ed8, 'movw r1, #0x314c; movt r1, #0x1000')
    b.seq(0x19ee4, 'blx r4; cmp r0, #0; bne.w #0x1a002')
    b.seq(0x1a002, 'movs r3, #1; str r3, [r7]; movs r6, #0')
    b.seq(0x19ef2, 'movw r3, #0xbcb1; movt r3, #0x1001; cmp r5, r3; bne #0x19f34; movs r2, #4; str r2, [r7]')
    b.seq(0x19f0e, 'movw r2, #0x315c; movt r2, #0x1000')
    b.seq(0x19f20, 'movs r3, #4; bl #0x1bdc0; cbnz r0, #0x19f2e; ldr r3, [r7, #0xc]; str r3, [r7]; b #0x19f30; ldr r3, [r7]; movs r6, #0')
    b.seq(0x1bcde, 'movs r3, #4; bl #0x1bdc0; cbnz r0, #0x1bcea; ldr r3, [sp, #0xc]; str r3, [r4]; mov r0, r5')
    b.seq(0x1a008, 'tst.w r3, #0x60000000; bne #0x1a020; tst.w r3, #0x10000000; beq #0x1a022; and r3, r3, #0xf; cmp r3, #4; it ne; movne r3, #2; bne #0x1a022; movs r3, #4; str.w r3, [r8]')
    b.wide(0x315c, 'DeviceState')
    b.wide(0x3174, '%s\\%s\\%s\\')
    b.wide(0x3188, 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\MMDevices')
    for addr, name in [(0x1bc8, 'Audio'), (0x1bc0, 'Render'), (0x1bc4, 'Capture')]:
        b.wide(b.u32(addr)-b.base, name)
    b.wide(0x32c4, '{%x.%x.%x.%08X}.')
    b.seq(0x1af98, 'movw r2, #0x32c4; movt r2, #0x1000')
    b.seq(0x1bdee, 'movw r4, #0x1bc0; movt r4, #0x1000; movw r3, #0x3188; movt r3, #0x1000; movw r2, #0x3174; movt r2, #0x1000; ldr.w r1, [r4, r1, lsl #2]')
    b.seq(0x1be8e, 'movw r4, #0xd160; movt r4, #0x1004')
    b.seq(0x1be9c, 'ldr r3, [pc, #0xa4]; mov.w r5, #-0x80000000; movs r2, #0; add r1, sp, #0x18; adds r0, r5, #2; blx r4')
    check(b.u32(0x1bf44), 0x20119, 'stock open mask')
    b.seq(0x1bebc, 'movw r4, #0xd158; movt r4, #0x1004')
    for addr, name in [(0x4d160, 'RegOpenKeyExW'), (0x4d158, 'RegQueryValueExW')]:
        check(b.iat[addr].decode(), name, 'registry import at ' + hex(addr))
    b.seq(0x1bed2, 'blx r4; mov r6, r0; cmp r6, #0; bgt #0x1bf16; blt #0x1bee2; ldr r3, [sp, #0x14]; cmp r3, sb; bne #0x1bf38')
    check(b.u32(0x1bf3c), 0x80070057, 'unexpected type result')
    print('  local GetState: failed registry read -> 4/S_OK; successful typed read -> map at 0x1a008')


def builder():
    b = AudioBinary('AudioEndpointBuilder.dll')
    b.guid(0x2c68, '4509f757-2d46-4637-8e62-ce7db944f57b')  # IKsJackDescription
    b.guid(0x2f18, '478f3a9b-e0c9-4827-9228-6f5505ffe76a')  # IKsJackDescription2
    b.seq(0x1b230, 'ldr r5, [r4, #0x34]')  # IPart::Activate
    b.seq(0x1b23a, 'movw r2, #0x2c68; movt r2, #0x1000')
    b.seq(0x1b266, 'movs r1, #0; adds.w r2, r7, #0x2a0; blx r5; mov r2, r0; str r2, [r7, #0x14]; cmp r2, #0; blt #0x1b2ee; ldr.w r3, [r7, #0x2b8]; cbnz r3, #0x1b282; movs r2, #1; str r2, [r7, #0x34]')
    b.seq(0x1b2a4, 'movw r2, #0x2f18; movt r2, #0x1000')
    b.seq(0x1b2ce, 'adds.w r2, r7, #0x200; blx r5; cmp r0, #0; blt #0x1b318; ldr.w r3, [r7, #0x204]; tst.w r3, #1')
    b.seq(0x1b358, 'ldr r3, [r7, #0x14]; cmp r3, #0; blt #0x1b390; ldr r3, [r7, #0x34]; cbz r3, #0x1b390')
    b.seq(0x1b376, 'movs r2, #8; mov r1, r6; blx r4')
    b.seq(0x1c81a, 'ldr r3, [r7, #0x34]; cbnz r3, #0x1c866')
    b.seq(0x1c85a, 'movs r2, #1; blx r4')
    b.seq(0x1b800, 'movw sb, #0xe47c; movt sb, #0x1000; movs r6, #3')
    check(struct.unpack_from('<3H', b.image, 0xe47c), (1, 0x92, 0x164), 'WAVE tag candidates')
    b.seq(0x1b812, 'ldrh r2, [sb], #2')
    b.seq(0x1b81e, 'bl #0x19abc; ldr r5, [r7, #0x3c]; cmp r0, #0; blt #0x1b862')
    b.seq(0x1b85e, 'movs r3, #1; str r3, [r7, #0x1c]')
    b.seq(0x1b874, 'subs r6, r6, #1; mov.w r3, #0; bne #0x1b810')
    b.seq(0x1b886, 'cbnz r3, #0x1b890; ldr.w r5, [pc, #0x764]; b.w #0x1cbba')
    check(b.u32(0x1bff0), 0x80070490, 'no successful path')
    b.guid(0xe558, '73647561-0000-0010-8000-00aa00389b71')  # KSDATAFORMAT_TYPE_AUDIO
    b.guid(0xe548, '05589f81-c356-11ce-bf01-00aa0055595a')  # KSDATAFORMAT_SPECIFIER_WAVEFORMATEX
    b.seq(0x19b92, 'str.w sl, [r7, #0x58]')  # wave tag overwrites subtype.Data1
    b.seq(0x19bda, 'adds.w r1, r7, #0x38; movs r2, #0x40; movs r3, #0; blx r5')
    b.seq(0x19c22, 'movs r1, #0; adds r2, r7, #4; blx r5')
    for addr, slot in [(0x19c5e, '0x10'), (0x19ca2, '0x30'), (0x19ce6, '0x20')]:
        b.seq(addr, f'ldr r4, [r3, #{slot}]')  # IPart::GetLocalId, GetTopologyObject, IDeviceTopology::GetDeviceId
    # Four non-contiguous DWORD literals for each stack-constructed GUID; pid is the candidate wave tag.
    for addr, fmtid in [((0x1a060, 0x1a048, 0x1a064, 0x1a05c), '9a82a7db-3ebb-41b4-83ba-18b7311718fc'),
                        ((0x1a058, 0x1a054, 0x1a050, 0x1a04c), '233164c8-1b2c-4c7d-bc68-b671687a2567')]:
        check(str(uuid.UUID(bytes_le=b''.join(b.image[r:r+4] for r in addr))), fmtid, 'cache key')
    b.seq(0x19b1e, 'str.w sl, [r7, #0x88]; str r0, [r7, #0x7c]; str.w sl, [r7, #0xa0]')
    b.seq(0x19d20, 'blx r4; ldr r1, [r7, #0x10]; ldr r2, [r7, #0x18]; cbnz r0, #0x19d54; cmp r1, r2; bne #0x19d54')
    b.seq(0x19da4, 'movs r3, #0x13; strh r3, [r7, #8]')  # VT_UI4
    b.seq(0x19dc2, 'blx r4; mov r5, r0; cmp r5, #0; blt.w #0x19f82')
    b.seq(0x19dfa, 'cbnz r0, #0x19e42; cmp r4, #0x1f; bne #0x19e42')
    b.seq(0x19f4a, 'movs r3, #0x1f; strh r3, [r7, #8]')  # VT_LPWSTR
    b.seq(0x19f6a, 'blx r4; movs r3, #0; str r3, [r7, #0x10]; ldr r3, [r7, #4]; ldr r2, [r7, #0x2c]; mov.w sb, #0; str.w sb, [r7, #4]; str r3, [r2]; movs r5, #0')
    print('  jack index 0 disconnected -> request 8; host candidate failure -> 0x80070490 before final request 1')
    print('  PCM part/device cache keys and write asymmetries confirmed; cache entries are clues, not current state')


if __name__ == '__main__':
    mmdevice()
    builder()
    print('PASS: fixed 15035 branches/data only. No board, guest, driver, media writes or stream test.')
