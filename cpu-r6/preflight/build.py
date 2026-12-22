#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline only. Build/verify twice. Never create a plain Android image on disk."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT = ROOT / 'build/windows-cpu-gpu-15035-r6/preflight'
R6 = ROOT / 'build/windows-touch-15035-0.2.1.0-r6'
DESKTOP = R6 / 'desktop/mocha-tf-r6.img'
PE = R6 / 'board/mocha-pe-r6.img'
NM = R6 / 'desktop/firmware.nm'
TEMPLATE = ROOT / 'desktop-boot/mocha-fastboot-v0.header'
FDT = ROOT / 'build/u-boot-src/scripts/dtc/libfdt'
USR = ROOT / '.deps/sysroot/usr'
BIN = USR / 'bin'
CROSS = str(BIN / 'arm-linux-gnueabihf-')
BASE, PAGE = 0x80a00000, 2048
ELF = 'cpu-preflight.elf'
SHA = {
    DESKTOP: 'c56fa2f65b9c1478d840f90a4bb10f1b0240c88857c381c0bfdfe4e0a8d9947c',
    PE: 'b89e6d015c1087e8614abe8317c105366a0b28f9cad2b7dca8bdb24157bb62fa',
    NM: 'a03de8430e772dd4134a69377b3d338a5d13c06abc5de809035f2de8ea4ddb18',
    TEMPLATE: '8f48fa625ad8652f3f83469b9c6f15e75f2c11b9f9de246578d3d69d7032ddec',
}
FONT_SHA = '0e59085fee9c08a842ccd750e7a60457f6de560596d33879ae281a7d43ad289f'
ASCII_SHA = '945164a13a1755c43b9321663e9d9d8ccfb0181f003432303c5cdcfb19feb00c'
FDT_FILES = ('fdt.c', 'fdt_ro.c', 'fdt.h', 'libfdt.h', 'libfdt_internal.h', 'libfdt_env.h')

def sha(data):
    return hashlib.sha256(data).hexdigest()

def sha_file(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

def check(condition, why):
    if not condition:
        raise RuntimeError(why)

def run(args, work, env, **kwargs):
    return subprocess.run(args, cwd=work, env=env, check=True, stdout=subprocess.PIPE,
                          **kwargs).stdout

def font():
    symbols = {s[2]: int(s[0], 16) for line in NM.read_text().splitlines()
               if len(s := line.split()) == 3 and re.fullmatch('[0-9a-fA-F]+', s[0])}
    address = symbols['video_fontdata_16x32']
    check(address == 0x80ae158c and symbols['_start'] == BASE, 'wrong R6 symbol locations')
    with DESKTOP.open('rb') as f:
        f.seek(PAGE + address - BASE)
        full = f.read(256 * 64)
    part = full[32 * 64:127 * 64]
    check(sha(full) == FONT_SHA and sha(part) == ASCII_SHA, 'R6 font identity mismatch')
    return part

def build(work, header, part):
    env = dict(os.environ, TMPDIR=str(work), LC_ALL='C', SOURCE_DATE_EPOCH='0',
               PYTHONDONTWRITEBYTECODE='1', PATH=f"{BIN}:{os.environ['PATH']}",
               LD_LIBRARY_PATH=f'{USR}/lib/x86_64-linux-gnu:{USR}/lib')
    (work / 'r6-ascii.bin').write_bytes(part)
    inc = work / 'inc'
    inc.mkdir()
    (inc / 'limits.h').write_text('#define INT_MAX __INT_MAX__\n')
    (inc / 'stdlib.h').write_text('#include <stddef.h>\n')
    (inc / 'string.h').write_text('''#include <stddef.h>
size_t strlen(const char *);
size_t strnlen(const char *,size_t);
void *memchr(const void *,int,size_t);
int memcmp(const void *,const void *,size_t);
void *memcpy(void *,const void *,size_t);
void *memmove(void *,const void *,size_t);
char *strrchr(const char *,int);
''')
    gcc = CROSS + 'gcc'
    gccinc = run([gcc, '-print-file-name=include'], work, env).decode().strip()
    flags = ['-marm','-march=armv7ve','-mfloat-abi=soft','-mno-unaligned-access',
             '-ffreestanding','-fno-builtin','-fno-strict-aliasing','-fno-strict-overflow',
             '-fno-stack-protector','-fno-pic','-fno-pie','-fno-unwind-tables',
             '-fno-asynchronous-unwind-tables','-ffunction-sections','-fdata-sections',
             '-ffile-prefix-map=' + str(ROOT) + '=mocha-uefi','-Os','-std=gnu11',
             '-Wall','-Werror=implicit-function-declaration','-DFDT_ASSUME_MASK=0',
             '-nostdinc','-I',inc,'-isystem',gccinc,'-I',FDT]
    objects = []
    for src in (HERE/'start.S', HERE/'handoff.c', HERE/'screen.c', FDT/'fdt.c', FDT/'fdt_ro.c'):
        obj = src.stem + '.o'
        run([gcc,*flags,'-c',src,'-o',obj],work,env)
        objects.append(obj)
    run([CROSS+'ld','-EL','--gc-sections','--orphan-handling=error','--build-id=none',
         '-T',HERE/'preflight.ld','-o',ELF,*objects],work,env)
    run([CROSS+'objcopy','-O','binary',ELF,'payload.bin'],work,env)
    raw = (work/'payload.bin').read_bytes()
    elf = (work/ELF).read_bytes()
    check(elf[:7] == b'\x7fELF\x01\x01\x01', 'not ELF32 little endian')
    typ, machine, ver, entry, phoff = struct.unpack_from('<HHIII', elf, 16)
    phsz, nph = struct.unpack_from('<HH', elf, 42)
    check((typ,machine,ver,entry,phsz,nph)==(2,40,1,BASE,32,2), 'ELF entry/ABI mismatch')
    segments = []
    rebuilt = bytearray(len(raw))
    for i in range(nph):
        t,off,va,pa,fs,ms,flags,align = struct.unpack_from('<8I',elf,phoff+i*phsz)
        check(t==1 and pa==va and fs==ms and 0<fs and off+fs<=len(elf) and
              BASE<=va and va+fs<=BASE+len(raw) and flags==(5,6)[i] and
              align>=4096 and off%align==va%align,'ELF LOAD bounds')
        rebuilt[va-BASE:va-BASE+fs] = elf[off:off+fs]
        segments.append(dict(start=hex(va),end_exclusive=hex(va+fs),file_offset=off,
                             bytes=fs,rights=('RX','RW')[i]))
    rx,rw = segments
    check(int(rx['start'],16)==BASE and int(rx['end_exclusive'],16)<=int(rw['start'],16)
          and rw['bytes']==8192 and int(rw['end_exclusive'],16)==BASE+len(raw)
          and len(raw)<=65536 and rebuilt==raw and raw[:4]==bytes.fromhex('00300fe1'),
          'raw bytes/ARM entry/RX/RW are not as linked')
    check(not run([CROSS+'nm','-u',ELF],work,env).strip(),'undefined symbols')
    # Same recipe as desktop-boot/make-board.py, lines 124-138: only kernel_size changes.
    img = header[:8]+struct.pack('<I',len(raw))+header[12:]+raw+bytes(-len(raw)%PAGE)
    fields=struct.unpack_from('<10I',img,8)
    check(img[:8]==b'ANDROID!' and fields==(len(raw),0x10008000,0,0x12000000,0,
          0x10f00000,0x10000100,PAGE,0,0) and len(img)==PAGE+len(raw)+(-len(raw)%PAGE)
          and not any(img[PAGE+len(raw):]) and img[12:PAGE]==header[12:], 'Android header/layout')
    # Android's own parser operates on an anonymous RAM file, never on a device or flashable file path.
    with os.fdopen(os.memfd_create('android-v0-host-audit'), 'w+b') as mem:
        mem.write(img); mem.flush(); mem.seek(0)
        out=work/'unpacked'
        run([BIN/'unpack_bootimg','--boot_img',f'/proc/self/fd/{mem.fileno()}','--out',out],
            work,env,pass_fds=(mem.fileno(),))
        check((out/'kernel').read_bytes()==raw,'independent unpack did not match ELF')
    summary=dict(elf_sha256=sha(elf),kernel_sha256=sha(raw),kernel_bytes=len(raw),
                 android_v0_bytes=len(img),android_v0_sha256=sha(img),android_transport_published=False,
                 kernel_offset=PAGE,kernel_padded_bytes=len(img)-PAGE,entry=hex(entry),
                 first_arm32_word='0xe10f3000: mrs r3, cpsr',segments=segments,
                 header_kernel_addr=hex(fields[1]),header_ramdisk_bytes=0,header_second_bytes=0,
                 header_version=0,header_dt_bytes=0,header_page=PAGE,
                 header_ramdisk_addr=hex(fields[3]),header_second_addr=hex(fields[5]),
                 header_tags_addr=hex(fields[6]),unpack_bootimg_kernel_matches=True,
                 gcc=run([gcc,'--version'],work,env).decode().splitlines()[0])
    return elf,img,summary

def main():
    check(OUT.resolve()==OUT,'output path may not be redirected through a symlink')
    before = {p:sha_file(p) for p in SHA}
    check(before==SHA,'R6 inputs or frozen header differ from pinned hashes')
    header=TEMPLATE.read_bytes()
    check(len(header)==PAGE,'bad frozen header length')
    for baseline in (DESKTOP,PE):
        with baseline.open('rb') as f: h=f.read(PAGE)
        check(h[:8]+h[12:]==header[:8]+header[12:], 'baseline header mismatch')
    part=font()
    with tempfile.TemporaryDirectory(dir='/var/tmp',prefix='mocha-cpu-preflight-') as td:
        root=Path(td)
        (root/'a').mkdir(); (root/'b').mkdir()
        a=build(root/'a',header,part); b=build(root/'b',header,part)
        check(a==b,'two independent builds disagree')
    after={p:sha_file(p) for p in SHA}
    check(after==before,'reference inputs changed while building')
    elf,_,record=a
    record.update(release='HOST_AUDIT_ONLY_NOT_BOARD_AUTHORIZED', independent_builds=2,
                  source_sha256={str(p.relative_to(ROOT)):sha_file(p) for p in
                                 [HERE/x for x in ('start.S','handoff.c','screen.c','preflight.ld','build.py')]+
                                 [FDT/x for x in FDT_FILES]},
                  inputs_sha256_before_after_equal={str(p.relative_to(ROOT)):v for p,v in after.items()},
                  r6_font_full_sha256=FONT_SHA,r6_ascii_sha256=ASCII_SHA,physical_boot=False)
    OUT.mkdir(parents=True,exist_ok=True)
    for name,data in ((ELF,elf),('build.json',(json.dumps(record,indent=2)+'\n').encode())):
        p=OUT/name
        check(not p.is_symlink(),'refusing symlink output')
        p.write_bytes(data)
    print(json.dumps(record,indent=2))

if __name__=='__main__':
    main()
