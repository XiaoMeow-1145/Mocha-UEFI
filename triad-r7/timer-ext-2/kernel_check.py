#!/usr/bin/python3 -B
"""Does the kernel of 15035 accept the extension? Its own code answers, in a processor emulator. No Windows is started.

Early in its start the kernel sets up its check of itself. One step goes through all HAL extensions and wants the table of functions
(.pdata) of each. Without one it gives up with 0xC000007B, and Windows stops with SYSTEM_THREAD_EXCEPTION_NOT_HANDLED, first parameter
0xC0000094. The first version of mochatmr.dll had no such table.

Nothing of the kernel is changed. Two of its own pieces run here on the finished file: the one that notes the table of a module, and that step.
The kernel is taken out of the untouched image of 15035 on this computer (or given with --kernel) and is not kept.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import pefile
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_PROT_ALL
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC
from check import moved

KERNEL = '4d543dcdce34d2dbc110e7d9e3c579d19574b2c68bdc75a205df3c9e0f8756d1'
IMAGE = ROOT / '.deps/windows-media/15035-arm32/sources/install.wim'
FILES = dict(ours=ROOT / 'build/windows-triad-r7/timer-ext-2/mochatmr.dll', first=ROOT / 'build/windows-triad-r7/timer-ext-1/mochatmr.dll',
             stock=ROOT / 'build/qemu-rt8-timer/reference/stock-HalExtTegra2.dll')
# places in this one kernel (relative)
NOTE_TABLE, TABLES, NO_DEBUGGER, LOADER_BLOCK = 0xc9aac, 0x2037b8, None, 0x26ad04
STEP, NO_TABLE, NEXT, DONE = 0x51bfe8, 0x51e4c2, 0x51cb24, 0x51cb34
CONTEXT = {0x15c: 0x7f444, 0x160: 0x7f420, 0x164: 0xe7ee4, 0x16c: 0xcf714, 0x168: 0xe5a64}      # routines of the kernel that the step calls through its own list
BASE, STACK, HEAP, STUB = 0x81230000, 0x90000000, 0x91000000, 0x92000000


def need(ok, message):
    if not ok:
        raise SystemExit('FAIL: ' + message)


def kernel(path):
    if path:
        data = Path(path).read_bytes()
    else:
        with tempfile.TemporaryDirectory(dir='/dev/shm', prefix='mocha-tmr-') as tmp:
            subprocess.run([ROOT / '刷机包/程序/tools/wimlib-imagex', 'extract', IMAGE, '1', '/Windows/System32/ntoskrnl.exe', '--dest-dir=' + tmp, '--no-acls'], check=True, capture_output=True,
                           env=dict(os.environ, LD_LIBRARY_PATH=str(ROOT / '刷机包/程序/tools')))
            data = (Path(tmp) / 'ntoskrnl.exe').read_bytes()
    need(hashlib.sha256(data).hexdigest() == KERNEL, 'another kernel than that of 15035')
    return pefile.PE(data=data, fast_load=True)


def judge(nt, data):
    """What the step says to one extension: how it ends, which functions it went through."""
    pe = pefile.PE(data=data)
    home = nt.OPTIONAL_HEADER.ImageBase
    image = bytearray(nt.get_memory_mapped_image())
    u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    u.mem_map(home, (len(image) + 0xffff) & ~0xffff)
    u.mem_write(home, bytes(image))
    size = pe.OPTIONAL_HEADER.SizeOfImage
    u.mem_map(BASE, 0x10000)
    u.mem_write(BASE, moved(pe, BASE).ljust(0x10000, b'\0'))
    for at in (STACK, HEAP, STUB):
        u.mem_map(at, 0x100000)
    u.mem_write(STUB, b'\x00\x20\x70\x47' * 64)             # returns 0
    put = lambda at, *v: u.mem_write(at, struct.pack('<%dI' % len(v), *v))
    get = lambda at: struct.unpack('<I', u.mem_read(at, 4))[0]
    reg = u.reg_read
    nt.parse_data_directories(directories=[1])
    for lib in nt.DIRECTORY_ENTRY_IMPORT:                    # what belongs to the HAL (levels of interrupts) does nothing here
        for i in lib.imports:
            put(i.address, STUB | 1)

    def run(start, ends, sp):
        u.reg_write(UC_ARM_REG_SP, sp)
        u.reg_write(UC_ARM_REG_LR, STUB + 0x81)
        hit = []

        def look(uc, at, n, _):
            if at in ends:
                hit.append(at)
                uc.emu_stop()
        hook = u.hook_add(UC_HOOK_CODE, look)
        u.emu_start(start | 1, 0, count=4000000)
        u.hook_del(hook)
        need(hit, f'the code of the kernel did not come to an end: {reg(UC_ARM_REG_PC) - home:#x}')
        return hit[0]

    put(home + TABLES, 1, 0x100, 0, 0, 0, home, len(image), 0)      # the first line of the list belongs to the kernel itself
    u.reg_write(UC_ARM_REG_R0, BASE)
    u.reg_write(UC_ARM_REG_R1, size)
    run(home + NOTE_TABLE, (STUB + 0x80,), STACK + 0x80000)
    noted = struct.unpack('<4I', u.mem_read(home + TABLES + 0x20, 16))
    need(get(home + TABLES) == 2 and noted[1:3] == (BASE, size), 'the module is not on the list')

    # the loader names the extensions in a list: block -> +0x84 -> +0x878, each entry names a module (+8), which knows its address (+0x18)
    block, more, entry, module, context, sp = HEAP, HEAP + 0x1000, HEAP + 0x3000, HEAP + 0x3100, HEAP + 0x10000, STACK + 0x40000
    put(home + LOADER_BLOCK, block)
    put(block + 0x84, more)
    put(more + 0x878, entry, entry)
    put(entry, more + 0x878, more + 0x878, module)
    put(module + 0x18, BASE)
    for at in range(0, 0x480, 4):
        put(context + at, 0)
    for at in (0x10c, 0x12c, 0x180, 0x184, 0x1b4):           # locks and levels of interrupts; "is it an address of a session": no
        put(context + at, STUB | 1)
    for at, routine in CONTEXT.items():
        put(context + at, home + routine | 1)
    put(context + 0x2b8, home + TABLES)
    put(context + 0x2c4, HEAP + 0x3200)
    put(context + 0x35c, 0xa00)
    put(context + 0x464, 0x80000)
    put(context + 0x3e8, *struct.unpack('<4I', u.mem_read(home + 0x201b28, 16)))      # names of sections that it treats in another way
    put(sp + 0x48, context)
    put(sp + 0x33c, 0)
    debugger = get(home + (0x51bfd8 + 4 & ~3) + 0x7f4)       # "no debugger", as on every tablet of a user
    u.mem_write(debugger, b'\1')
    functions = []

    def seen(uc, at, n, _):
        if at == home + CONTEXT[0x16c] and reg(UC_ARM_REG_R1) == BASE:
            functions.append(reg(UC_ARM_REG_R2))
    hook = u.hook_add(UC_HOOK_CODE, seen, begin=home + CONTEXT[0x16c], end=home + CONTEXT[0x16c])
    end = run(home + STEP, (home + DONE,), sp)
    u.hook_del(hook)
    status = reg(UC_ARM_REG_R3)
    return dict(table=bool(noted[0]), entries=noted[3] // 8, went_through=len(set(functions)), status=f'{status:#010x}', accepted=status < 0x80000000)


def lengths(data):
    """Each line of .pdata against the code: it starts at the start of a function, functions do not overlap, and the code ends where the line says."""
    import capstone
    pe = pefile.PE(data=data)
    image, d = pe.get_memory_mapped_image(), pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    out, last = [], 0
    for at in range(d.VirtualAddress, d.VirtualAddress + d.Size, 8):
        start, how = struct.unpack_from('<2I', image, at)
        words = how >> 2 & 0x7ff if how & 3 else struct.unpack_from('<I', image, how)[0] & 0x3ffff
        begin, end = start & ~1, (start & ~1) + 2 * words
        code = list(md.disasm(image[begin:end], begin))
        out.append(dict(at=begin, end=end, good=begin >= last and code and code[-1].address + code[-1].size == end and code[0].mnemonic.startswith(('push', 'stmdb', 'str', 'sub'))))
        last = end
    return out


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument('--kernel', help='ntoskrnl.exe of 15035, instead of the one in the image')
    cli.add_argument('--write', action='store_true', help='write kernel-checks.json')
    a = cli.parse_args()
    nt, found = kernel(a.kernel), {}
    for name, path in FILES.items():
        if path.exists():
            data = path.read_bytes()
            found[name] = dict(sha256=hashlib.sha256(data).hexdigest(), **judge(nt, data))
            print(name, json.dumps(found[name]))
    checks = {'the extension of Microsoft is accepted': found.get('stock', {}).get('accepted') is True,
              'the first version is refused, as on the tablets of others': found.get('first', {}).get('status') == '0xc000007b'}
    if 'ours' in found:
        lines = lengths(FILES['ours'].read_bytes())
        checks['this version is accepted'] = found['ours']['accepted'] and found['ours']['went_through'] >= found['ours']['entries'] > 0
        checks['the table fits the code'] = len(lines) == found['ours']['entries'] and all(x['good'] for x in lines)
    for k, v in checks.items():
        print('ok  ' if v else 'FAIL', k)
    if a.write:
        need(all(checks.values()) and 'ours' in found, 'nothing written')
        (HERE / 'kernel-checks.json').write_text(json.dumps(dict(kernel_sha256=KERNEL, files=found, checks=checks, kernel_check_py_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                                                                 label='离线：处理器模拟器，没有启动 Windows'), indent=1, ensure_ascii=False) + '\n')
    sys.exit(not all(checks.values()))


if __name__ == '__main__':
    main()
