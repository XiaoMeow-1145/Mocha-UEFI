#!/usr/bin/env python3
"""Make a standalone, unsigned development PE32. Never open a boot image."""
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
CACHE = HERE.parents[1] / '.deps' / 'sysroot' / 'usr'
IMAGE = HERE / 'mp-query.dev.efi'
FLAGS = ('-std=c11 -Os -Wall -Wextra -Werror -march=armv7-a -mthumb -mabi=aapcs '
         '-mfloat-abi=soft -mno-unaligned-access -ffixed-r9 -ffreestanding -fpie '
         '-fno-stack-protector -fno-builtin -fno-unwind-tables -fno-asynchronous-unwind-tables '
         '-fno-jump-tables -fshort-wchar -nostdinc').split()


def require(test, detail):
    if not test:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def align(n, a):
    return (n + a - 1) & -a


def pe32(code, entry, fixup):
    # One RX section and one discardable R section. ImageBase=0; all code/data
    # references are PC-relative except for entry_target in entry.S.
    page, sector, rva = 4096, 512, 4096
    next_rva = align(rva + len(code), page)
    reloc = struct.pack('<IIHH', fixup & -page, 12, 0x3000 | (fixup & (page - 1)), 0)
    headers = bytearray(sector)
    headers[:2] = b'MZ'
    struct.pack_into('<I', headers, 60, 0x80)
    struct.pack_into('<4sHHIIIHH', headers, 0x80, b'PE\0\0', 0x1c2, 2, 0, 0, 0, 224, 0x102)
    opt = 0x98
    code_raw = align(len(code), sector)
    struct.pack_into('<HBB9I', headers, opt, 0x10b, 0, 0, code_raw, sector, 0,
                     entry, rva, next_rva, 0, page, sector)
    struct.pack_into('<IIIHH', headers, opt + 56, next_rva + page, sector, 0, 10, 0x140)
    struct.pack_into('<I', headers, opt + 92, 16)
    struct.pack_into('<II', headers, opt + 96 + 5*8, next_rva, len(reloc))
    fmt = '<8s6I2HI'
    struct.pack_into(fmt, headers, opt + 224, b'.text', len(code), rva, code_raw, sector,
                     0, 0, 0, 0, 0x60000020)
    struct.pack_into(fmt, headers, opt + 264, b'.reloc', len(reloc), next_rva,
                     sector, sector + code_raw, 0, 0, 0, 0, 0x42000040)
    return bytes(headers) + code.ljust(code_raw, b'\0') + reloc.ljust(sector, b'\0')


def build():
    env = dict(os.environ, LC_ALL='C', SOURCE_DATE_EPOCH='0')
    prefix = os.environ.get('CROSS_COMPILE', 'arm-linux-gnueabihf-')
    if 'CROSS_COMPILE' not in os.environ and (CACHE/'bin'/f'{prefix}gcc').is_file():
        env.update(PATH=f"{CACHE}/bin:{env['PATH']}",
                   LD_LIBRARY_PATH=f'{CACHE}/lib/x86_64-linux-gnu:{CACHE}/lib')
    with tempfile.TemporaryDirectory(prefix='.mp-build-', dir=HERE) as temp:
        work = Path(temp)
        env['TMPDIR'] = str(work)

        def run(tool, *args):
            return subprocess.check_output([prefix + tool, *args], cwd=work, env=env)

        run('gcc', *FLAGS, '-c', HERE/'query.c', '-o', 'query.o')
        run('gcc', '-march=armv7-a', '-mthumb', '-mfloat-abi=soft', '-c', HERE/'entry.S', '-o', 'entry.o')
        run('ld', '-EL', '--emit-relocs', '--build-id=none', '-T', HERE/'image.ld',
            'entry.o', 'query.o', '-o', 'image.elf')
        elf = (work/'image.elf').read_bytes()
        require(elf[:7] == b'\x7fELF\x01\x01\x01' and struct.unpack_from('<HH', elf, 16) == (2, 40),
                'expected ARM32 little-endian executable ELF')
        entry, = struct.unpack_from('<I', elf, 24)
        require(entry == 0x1001 and not run('nm', '-u', 'image.elf').strip(), 'wrong Thumb entry / unresolved symbols')
        sections = run('objdump', '-h', 'image.elf').decode().splitlines()
        for i, line in enumerate(sections):
            if 'ALLOC' in line:
                sec = sections[i-1].split()
                require(sec[1] == '.text' or int(sec[2], 16) == 0, f'unexpected ELF allocated section: {sec}')
        # Everything other than this single absolute pointer must move with the code.
        rels = re.findall(r'^\s*([0-9a-f]+)\s+\S+\s+(R_ARM_\S+)\s+\S+\s+(\S+)',
                          run('readelf', '-Wr', 'image.elf').decode(), re.M)
        permitted = {'R_ARM_REL32', 'R_ARM_THM_JUMP24', 'R_ARM_THM_CALL', 'R_ARM_THM_JUMP19'}
        abs32 = [(int(a, 16), sym) for a, typ, sym in rels if typ == 'R_ARM_ABS32']
        require(len(abs32) == 1 and abs32[0] == (0x1004, 'efi_main') and
                all(typ in permitted | {'R_ARM_ABS32'} for _, typ, _ in rels), f'unhandled relocation: {rels}')
        run('objcopy', '-O', 'binary', '--only-section=.text', 'image.elf', 'code.bin')
        code = (work/'code.bin').read_bytes()
        literal, = struct.unpack_from('<I', code, 4)
        require(literal & 1 and 0x1008 <= literal < 0x1000 + len(code), 'bad Thumb branch literal')
        image = pe32(code, entry, abs32[0][0])
        meta = dict(compiler=run('gcc', '--version').decode().splitlines()[0],
                    linker=run('ld', '--version').decode().splitlines()[0],
                    target=run('gcc', '-dumpmachine').decode().strip(), cflags=FLAGS,
                    bytes=len(image), sha256=sha(image), subsystem='EFI_APPLICATION',
                    machine='ARMTHUMB_MIXED (0x01c2)', pe='PE32', entry_rva=hex(entry),
                    highlow_relocations=1, imports=0, unsigned=True)
        return image, meta


if __name__ == '__main__':
    blob, facts = build()
    IMAGE.write_bytes(blob)
    print(f"{IMAGE.name}: {len(blob)} bytes, sha256 {facts['sha256']}")
