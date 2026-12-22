#!/usr/bin/env python3
"""Execute the shipped Thumb instructions against synthetic, guarded EFI tables."""
import struct
from uuid import UUID

import pefile
from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE, UC_HOOK_INTR,
                     UC_PROT_READ as R, UC_PROT_WRITE as W, UC_PROT_EXEC as X)
from unicorn import arm_const as arm

from build import require

SUCCESS, INVALID, UNSUPPORTED, DEVICE, NOT_FOUND = 0, 0x80000002, 0x80000003, 0x80000007, 0x8000000e
# Model-only virtual addresses, unrelated to any R6 artifact or device.
TABLE, CODE, STACK, PAGE = 0x200000, 0x240000, 0x300000, 0x1000
ST, BS, CON, MP = TABLE, TABLE + 0x100, TABLE + 0x300, TABLE + 0x400
TRAP = CODE + 0x100       # All unused protocol methods/boot services point here.
RETURN = CODE + 0x120
POISON = 0xe1e1e1e1       # Not mapped: even a read of a GOP interface must fail.
STACK_END = STACK + 0x4000
SLOTS = dict(out=CODE, locate=CODE+4, count=CODE+8, who=CODE+12, info=CODE+16)
GUID = {UUID('9042a9de-23dc-4a38-96fb-7aded080516a').bytes_le: 'GOP',
        UUID('3fdda605-a76e-4f46-ad29-12f4531b3d08').bytes_le: 'MP'}
REG = [arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3]
SAVED = [getattr(arm, f'UC_ARM_REG_R{n}') for n in range(4, 12)]


def load_image(uc, blob, base):
    """Independently parse PE32 and apply its relocation directory, not ELF symbols."""
    pe = pefile.PE(data=blob)
    opt = pe.OPTIONAL_HEADER
    require(pe.FILE_HEADER.Machine == 0x1c2 and opt.Magic == 0x10b and opt.Subsystem == 10 and
            opt.SectionAlignment == PAGE and opt.ImageBase == 0 and opt.AddressOfEntryPoint & 1,
            'unexpected ARM/Thumb EFI PE header')
    require(opt.DATA_DIRECTORY[1].Size == opt.DATA_DIRECTORY[1].VirtualAddress == 0, 'PE has imports')
    require([s.Name.rstrip(b'\0') for s in pe.sections] == [b'.text', b'.reloc'], 'unexpected sections')
    require(pe.sections[0].Characteristics == 0x60000020 and pe.sections[1].Characteristics == 0x42000040,
            'unexpected section permissions')
    for s in pe.sections:
        raw = s.get_data()[:s.Misc_VirtualSize]
        length = (len(raw) + PAGE - 1) & -PAGE
        uc.mem_map(base+s.VirtualAddress, length, R | (X if s.Characteristics & 0x20000000 else 0))
        uc.mem_write(base+s.VirtualAddress, raw)
    fixed = 0
    for block in pe.DIRECTORY_ENTRY_BASERELOC:
        for reloc in block.entries:
            if reloc.type == 0:
                continue
            require(reloc.type == 3 and pe.sections[0].contains_rva(reloc.rva), 'bad HIGHLOW')
            addr = base + reloc.rva
            target, = struct.unpack('<I', uc.mem_read(addr, 4))
            require(pe.sections[0].contains_rva(target & ~1) and target & 1, 'not a Thumb pointer')
            uc.mem_write(addr, struct.pack('<I', target + base))
            fixed += 1
    require(fixed == 1 and pe.sections[0].contains_rva(opt.AddressOfEntryPoint & ~1), 'bad entry/relocs')
    return base + opt.AddressOfEntryPoint


def row(cfg, i):
    return (cfg.get('ids', {}).get(i, 0x1234567800000000 + i),
            cfg.get('flags', {}).get(i, 7 if i == 0 else 6), (3, 0x100 + i, i & 1))


def execute(blob, base, cfg):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    entry = load_image(uc, blob, base)
    uc.mem_map(TABLE, PAGE, R)
    uc.mem_map(CODE, PAGE, R | X)
    uc.mem_map(STACK, STACK_END - STACK, R | W)
    uc.mem_write(STACK, b'\x55' * (STACK_END - STACK))
    fault = cfg.get('fault')
    lines, calls = [], []
    counts = dict(out=0, forbidden=0)

    def put(addr, *words):
        uc.mem_write(addr, struct.pack('<' + 'I'*len(words), *words))

    def stack_ptr(addr, size, align=4):
        require(STACK <= addr <= STACK_END-size and addr % align == 0, 'bad stack output pointer')
        return addr

    uc.mem_write(ST, b'IBI SYST' if fault != 'st_signature' else b'BADSTSIG')
    put(ST+8, 0x2006e, 60 if fault == 'short_st' else 72)
    put(ST+44, 0 if fault == 'no_console' else CON)
    put(ST+60, 0 if fault == 'no_bs' else BS)
    uc.mem_write(BS, b'BOOTSERV' if fault != 'bs_signature' else b'BADBSSIG')
    put(BS+8, 0x2006e, 172 if fault == 'short_bs' else 200)
    put(BS+24, *([TRAP | 1] * 44))
    put(BS+0xac, 0 if fault == 'no_locate' else SLOTS['locate'] | 1)
    put(CON, TRAP | 1, 0 if fault == 'no_output_method' else SLOTS['out'] | 1)
    put(MP, 0 if fault == 'no_count' else SLOTS['count'] | 1,
        0 if fault == 'no_info' else SLOTS['info'] | 1, *([TRAP | 1] * 4),
        0 if fault == 'no_who' else SLOTS['who'] | 1)
    # The hooks supply synthetic return values; each stub really executes BX LR.
    for addr in SLOTS.values():
        uc.mem_write(addr, b'\x70\x47')
    uc.mem_write(TRAP, b'\x00\xbe')
    uc.mem_write(RETURN, b'\x00\xbe')
    for i, reg in enumerate(SAVED):
        uc.reg_write(reg, 0x13570000 + i)
    uc.reg_write(REG[0], POISON)
    uc.reg_write(REG[1], 0 if fault == 'no_st' else ST)
    uc.reg_write(arm.UC_ARM_REG_SP, STACK_END)
    uc.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
    total, enabled = cfg.get('total', 4), cfg.get('enabled', 4)
    finished = False

    def callback(ctx, addr, size, _):
        nonlocal finished
        if addr == RETURN:
            finished = True
            ctx.emu_stop()
            return
        if addr == TRAP or addr not in SLOTS.values():
            counts['forbidden'] += 1
            raise AssertionError('unapproved EFI method')
        require(ctx.reg_read(arm.UC_ARM_REG_SP) % 8 == 0, 'misaligned AAPCS call')
        a, b, c, _ = (ctx.reg_read(k) for k in REG)
        rc = SUCCESS
        if addr == SLOTS['out']:
            require(a == CON, 'bad OutputString This')
            chars = bytearray()
            for off in range(0, 480, 2):
                pair = bytes(ctx.mem_read(stack_ptr(b + off, 2, 2), 2))
                if pair == b'\0\0':
                    break
                chars.extend(pair)
            else:
                raise AssertionError('unterminated EFI console line')
            s = chars.decode('utf-16le')
            require(s.endswith('\r\n') and s[:-2].isascii() and '\n' not in s[:-2], 'invalid console record')
            counts['out'] += 1
            if counts['out'] == cfg.get('out_error_at'):
                rc = DEVICE
            else:
                lines.append(s[:-2])
        elif addr == SLOTS['locate']:
            require(b == 0, 'LocateProtocol Registration must be NULL')
            name = GUID[bytes(ctx.mem_read(a, 16))]
            require(ctx.mem_read(stack_ptr(c, 4), 4) == b'\0'*4, 'Interface not cleared before call')
            rc = cfg.get(name, SUCCESS)
            iface = (MP if name == 'MP' else POISON) if rc == SUCCESS else POISON
            put(c, 0 if cfg.get('null_iface') == name else iface)
            calls.append(name)
        else:
            require(a == MP, 'bad MP Services This')
            if addr == SLOTS['count']:
                calls.append('count')
                rc = cfg.get('count_status', SUCCESS)
                require(b != c, 'count output alias')
                put(stack_ptr(b, 4), total if rc == SUCCESS else POISON)
                put(stack_ptr(c, 4), enabled if rc == SUCCESS else POISON)
            elif addr == SLOTS['who']:
                calls.append('who')
                rc = cfg.get('who_status', SUCCESS)
                put(stack_ptr(b, 4), cfg.get('self', 0) if rc == SUCCESS else POISON)
            else:
                require(b < min(total, 16), 'unbounded or extended-topology query')
                stack_ptr(c, 48, 8)
                require(bytes(ctx.mem_read(c, 48)) == bytes(48), 'previous CPU data leaked into new call')
                calls.append(f'info:{b}')
                rc = cfg.get('info_errors', {}).get(b, SUCCESS)
                if rc == SUCCESS:
                    ident, flags, (pkg, core, thread) = row(cfg, b)
                    ctx.mem_write(c, struct.pack('<Q4I', ident, flags, pkg, core, thread))
                else:
                    ctx.mem_write(c, b'\xa5'*48)   # Outputs are not evidence on failure.
        ctx.reg_write(REG[0], rc)
        for reg in REG[1:] + [arm.UC_ARM_REG_R12]:
            ctx.reg_write(reg, POISON)   # Caller-saved registers really are volatile.

    def interrupted(*args):
        raise AssertionError('unexpected interrupt or supervisor call')

    uc.hook_add(UC_HOOK_INTR, interrupted)
    uc.hook_add(UC_HOOK_CODE, callback, begin=CODE, end=CODE+PAGE-1)
    uc.emu_start(entry, 0, count=350000)
    require(finished and uc.reg_read(arm.UC_ARM_REG_SP) == STACK_END and
            all(uc.reg_read(reg) == 0x13570000+i for i, reg in enumerate(SAVED)),
            'entry did not return within budget with AAPCS state intact')
    return dict(rc=uc.reg_read(REG[0]), calls=calls, console=lines, output_calls=counts['out'],
                forbidden_calls=counts['forbidden'])
