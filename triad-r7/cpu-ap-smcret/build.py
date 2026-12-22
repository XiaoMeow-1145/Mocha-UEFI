#!/usr/bin/python3 -B
"""Offline link of the SMC return probe (PLAN.md). Never packs; nothing here runs on a device.

The probe is the December 13 witness-gate field image (../cpu-ap-field) with
two changes, applied here as exact text edits to staged copies; no file of
another module is changed:
  - ap-board.c, mab_smc() only: CPSR is read before the call; after it,
    calls, fn, arg1, arg2, CPSR and r0-r2 as returned go into
    mocha_ap_smc[8] (initialised .data: 0, then all-ones words). The SMC
    instruction and its register constraints are those of the original;
  - observe.h (this directory): the record is printed and flushed before
    the 27 read-only values of December 12; title and tail name the probe.
Everything else, including the launch flow if the call returns 0, is the
field image.

One scratch directory, in this order:
  1. ../cpu-ap-board's link, which must reproduce its receipt (via
     ../cpu-ap-field/build.py link_ap, pinned);
  2. ../cpu-ap-field's field link, which must reproduce its receipt (raw,
     map and objects): the image that ran on the board on December 13;
  3. the probe AP link (staged ap-board.c edited) and the probe field link.
Checks on the probe:
  - object comparison with links 1 and 2 at section level (relocations
    resolved to symbols or string contents): in ap-publisher.o only
    .text.mab_smc changes and the record is the only new section and symbol;
    in the launcher object only .text.mocha_show_ap_facts changes;
    ap-early.o and facts.o are byte-identical (facts.o also to December 12);
  - ../cpu-ap-board linked_checks(): still one SMC in the firmware, in
    mab_smc; MCR only in mach_cpu_init; glue only from the publisher;
  - record: one 32-byte .data object inside the relocated image and below the
    RAM disk, initial bytes 00 x 4 + ff x 28, referenced only from mab_smc and
    the observer through literal words, no MOVW/MOVT in either;
  - observer: the launcher ends in it; title, two record lines and the
    reading line, then one flush, then the reader; one WFI loop, no return,
    no SMC/MCR/MRC/MSR/MRS/CPS; do_bootefi_exec not called by the launcher;
  - replay.py: the publisher replay of ../cpu-ap-board's ten scenarios must
    equal its receipt on the probe link; with three more monitor answers,
    every scenario's record must equal the model and the photo judge must
    say MEASURED exactly when one call was made; the observer replay with
    four value fixtures x four record fixtures and three reader patches;
  - mutations (the 13 of ../cpu-ap-field adapted, 8 new), each relinked, must
    be rejected by the publisher replay, the observer replay or the linked
    checks.
--write creates receipt.json once; --verify compares a fresh run with it.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent

SCRIPTS = {
    TRIAD / 'cpu-ap-field/build.py': '58b4ccbd097050a5ad315e61f4b52bffdd1847315edccf364717142032eb1d68',
}
for _path, _digest in SCRIPTS.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned script changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


af = load('mocha_ap_field_build_for_smcret', TRIAD / 'cpu-ap-field/build.py')
pr = load('mocha_ap_smcret_replay', HERE / 'replay.py')
ab, mp, fw = af.ab, af.mp, af.fw
require, sha, run, pfx = af.require, af.sha, af.run, af.pfx

RECEIPT = HERE / 'receipt.json'
OBSERVER = HERE / 'observe.h'
AF_RECEIPT = TRIAD / 'cpu-ap-field/receipt.json'
PINS = {
    **af.PINS,
    AF_RECEIPT: '8045faf656c4b231f381b052a24ba749056e2a3540e5a9c80533c52d1814e860',
    af.OBSERVER: 'f5574f806d0337d00784ac20b3b0ac483540843f151504d68ac23ed3f47fafc6',
    ab.BOARD_C: '80c5b7c7dd6e05d618655080ca0dbf7a2e913325faf2117f5e06326041d355a0',
    ab.PUBLISHER: 'f51b3a3afad55839fe96fc0436d7d88c4ab55ca928ce982ac80b25370212de89',
    ab.EARLY: 'db26ed210baff707dadc5d84d0842f5ee59ce2950f19ef8208873a962d23e970',
}
RECORD = pr.RECORD

OLD_SMC = '''/* The stock TLK monitor saves the caller's r0-r12 and lr and writes r0 back. */
MAB_FN u32 mab_smc(void *ctx, u32 fn, u32 arg1, u32 arg2)
{
	register u32 r0 asm("r0") = fn;
	register u32 r1 asm("r1") = arg1;
	register u32 r2 asm("r2") = arg2;

	(void)ctx;
	asm volatile(".arch_extension sec\\n\\tsmc\\t#0"
		     : "+r"(r0), "+r"(r1), "+r"(r2)
		     : : "r3", "ip", "lr", "memory", "cc");
	return r0;
}
'''
NEW_SMC = '''/*
 * SMC return probe (../cpu-ap-smcret): the record of the launch call, read by
 * the probe observer after the publisher has run: calls, fn, arg1, arg2, CPSR
 * before the call, then r0-r2 as the call returned them. Initialised .data,
 * copied by relocation like mocha_ap_early, so a probe that never called
 * shows calls 0 and all-ones words. Only mab_smc() writes it.
 */
extern u32 mocha_ap_smc[8];
u32 mocha_ap_smc[8] = { 0, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u };

/* The stock TLK monitor saves the caller's r0-r12 and lr and writes r0 back. */
MAB_FN u32 mab_smc(void *ctx, u32 fn, u32 arg1, u32 arg2)
{
	u32 cpsr, out0, out1, out2;

	(void)ctx;
	asm volatile("mrs %0, cpsr" : "=r"(cpsr));
	{
		register u32 r0 asm("r0") = fn;
		register u32 r1 asm("r1") = arg1;
		register u32 r2 asm("r2") = arg2;

		asm volatile(".arch_extension sec\\n\\tsmc\\t#0"
			     : "+r"(r0), "+r"(r1), "+r"(r2)
			     : : "r3", "ip", "lr", "memory", "cc");
		out0 = r0;
		out1 = r1;
		out2 = r2;
	}
	mocha_ap_smc[0] += 1;
	mocha_ap_smc[1] = fn;
	mocha_ap_smc[2] = arg1;
	mocha_ap_smc[3] = arg2;
	mocha_ap_smc[4] = cpsr;
	mocha_ap_smc[5] = out0;
	mocha_ap_smc[6] = out1;
	mocha_ap_smc[7] = out2;
	return out0;
}
'''
MARKERS = (b'Mocha R7 | SMC return probe, then board facts (read only)\n\0',
           b'smc calls=%08x fn=%08x a1=%08x a2=%08x cpsr=%08x\n\0',
           b'smc out r0=%08x r1=%08x r2=%08x sum=%08x\n\0',
           b'reading 21 registers and 6 CPU values\n\0', b'begin schema=board-facts/1\n\0',
           b'end result=read sum=%08x\n\0',
           b'Mocha R7 | SMC probe done | Windows will not start | hold power to turn off\n\0',
           b'Windows loader verified at %s (%lu bytes RAM); not starting it\n\0')
OBSERVER_CALLS = ('puts', 'printf', 'video_sync_all', 'mocha_board_facts')
USERS = ('mab_smc', 'mocha_show_ap_facts')     # the only functions that may name the record


def probe_board():
    text = mp.regular(ab.BOARD_C).read_text()
    require(text.count(OLD_SMC) == 1, 'mab_smc() in ap-board.c changed')
    return text.replace(OLD_SMC, NEW_SMC)


def probe_texts():
    """The field image's staged launcher and reader, with this directory's observer."""
    return dict(af.texts(), **{'observe.h': mp.regular(OBSERVER).read_text()})


# ---- object comparison ---------------------------------------------------------------------------
STRINGS = re.compile(r'\.rodata(?:\.\S+)?\.str\d+\.\d+')       # .rodata.str1.1, .rodata.<fn>.str1.1


def elf_view(path):
    """Allocated sections of an ARM ELF32 object as words, relocated words resolved to a symbol or a string."""
    data = Path(path).read_bytes()
    require(data[:6] == b'\x7fELF\x01\x01', 'not a little-endian ELF32 object: ' + str(path))
    shoff, = struct.unpack_from('<I', data, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x2e)
    sh = [struct.unpack_from('<10I', data, shoff + i * shentsize) for i in range(shnum)]

    def cstr(blob, off):
        return blob[off:blob.index(b'\0', off)].decode('latin-1')

    def content(i):
        return b'' if sh[i][1] == 8 else data[sh[i][4]:sh[i][4] + sh[i][5]]

    names = [cstr(data, sh[shstrndx][4] + s[0]) for s in sh]
    require(not any(s[1] == 4 for s in sh), 'RELA section in an ARM object')
    symtab = [i for i, s in enumerate(sh) if s[1] == 2]
    require(len(symtab) == 1, 'symbol tables')
    st = sh[symtab[0]]
    strtab = content(st[6])
    syms = [(cstr(strtab, n), v, size, info, shndx) for n, v, size, info, _, shndx in
            (struct.unpack_from('<IIIBBH', data, st[4] + 16 * k) for k in range(st[5] // 16))]
    defined = {}
    for n, v, _, info, shndx in syms:
        if n and not n.startswith('$') and info & 15 in (0, 1, 2) and 0 < shndx < 0xff00:
            defined.setdefault(shndx, {}).setdefault(v, n)
    rels = {}
    for s in sh:
        if s[1] == 9:
            for k in range(s[5] // 8):
                off, info = struct.unpack_from('<II', data, s[4] + 8 * k)
                rels.setdefault(s[7], {})[off] = (info & 0xff, info >> 8)

    def target(index, addend):
        n, _, _, info, shndx = syms[index]
        if info & 15 == 3:                                       # section symbol
            if STRINGS.fullmatch(names[shndx]):
                return ('str', cstr(content(shndx), addend))
            return ('at', defined.get(shndx, {}).get(addend, '%s+0x%x' % (names[shndx], addend)))
        return ('sym', n, addend)

    view = {}
    for i, s in enumerate(sh):
        if not s[2] & 2 or STRINGS.fullmatch(names[i]):      # allocated; strings compared where used
            continue
        if s[1] == 8:
            view[names[i]] = ('nobits', s[5])
            continue
        blob, r = content(i), rels.get(i, {})
        require(all(off % 4 == 0 and off + 4 <= len(blob) for off in r), 'unaligned relocation in ' + names[i])
        words = []
        for off in range(0, len(blob) - len(blob) % 4, 4):
            w, = struct.unpack_from('<I', blob, off)
            if off in r:
                kind, index = r[off]
                words.append((kind, target(index, w)) if kind == 2 else (kind, target(index, 0), w))  # 2: ABS32
            else:
                words.append(w)
        view[names[i]] = (tuple(words), blob[len(blob) - len(blob) % 4:])
    symbols = {n for n, _, _, info, shndx in syms
               if n and not n.startswith('$') and info & 15 in (0, 1, 2) and 0 < shndx < 0xff00}
    return view, symbols


def object_diff(a, b):
    va, sa = elf_view(a)
    vb, sb = elf_view(b)
    return dict(sections_compared=len(va.keys() & vb.keys()),
                changed_sections=sorted(k for k in va.keys() & vb.keys() if va[k] != vb[k]),
                added_sections=sorted(vb.keys() - va.keys()), removed_sections=sorted(va.keys() - vb.keys()),
                added_symbols=sorted(sb - sa), removed_symbols=sorted(sa - sb))


def minimal_diff(field_pub, field_early, field_stage, probe_pub, probe_early, probe_stage):
    pub = object_diff(field_pub, probe_pub)
    launcher = object_diff(field_stage / 'diagnostic-ap-field.o', probe_stage / 'diagnostic-ap-field.o')
    require(pub['changed_sections'] == ['.text.mab_smc'] and pub['added_symbols'] == [RECORD] and
            pub['added_sections'] == ['.data.' + RECORD] and not pub['removed_sections'] and
            not pub['removed_symbols'], f'ap-publisher.o differs beyond mab_smc and the record: {pub}')
    require(launcher['changed_sections'] == ['.text.mocha_show_ap_facts'] and not launcher['added_sections'] and
            not launcher['removed_sections'] and not launcher['added_symbols'] and not launcher['removed_symbols'],
            f'the launcher object differs beyond the observer: {launcher}')
    same = dict(ap_early=sha(field_early) == sha(probe_early),
                facts=sha(field_stage / 'facts.o') == sha(probe_stage / 'facts.o'))
    require(all(same.values()), f'ap-early.o or facts.o differs: {same}')
    return dict(ap_publisher=pub, launcher=launcher, byte_identical=dict(ap_early_object=sha(probe_early),
                                                                       facts_object=sha(probe_stage / 'facts.o')))


# ---- linked checks -------------------------------------------------------------------------------
def nm_rows(elf):
    return [line.split() for line in run([pfx + 'nm', '-n', '-S', '--defined-only', elf]).splitlines()]


def record_checks(stage, funcs, field_funcs):
    elf, raw = stage / 'firmware.elf', (stage / 'firmware.bin').read_bytes()
    rows = nm_rows(elf)
    at = {r[-1]: int(r[0], 16) for r in rows}
    hits = [r for r in rows if len(r) == 4 and r[3] == RECORD]
    require(len(hits) == 1 and hits[0][2] == 'D' and int(hits[0][1], 16) == 32, f'record symbol {hits}')
    rec = int(hits[0][0], 16)
    require(at['__image_copy_start'] <= rec and rec + 32 <= at['__image_copy_end'] and
            rec + 32 <= at['diagnostic_media'], 'record outside the relocated image or not below the RAM disk')
    require(raw[rec - at['_start']:][:32] == bytes(4) + b'\xff' * 28, 'record initial bytes')
    # build/mocha15035-storage/objects/stack.S: .space 0x40000, then the label winprobe_early_stack_top;
    # patches/0004 makes crt0 start the pre-relocation stack there, growing down.
    top = at['winprobe_early_stack_top']
    inside = [r[-1] for r in rows if top - 0x40000 <= int(r[0], 16) < top]
    require(not inside and rec >= top, f'record inside the pre-relocation stack, or symbols in it: {inside}')
    # A literal equal to the record's address is a use of the record, unless another symbol is defined at
    # that address and the same word sits at the same pc of the same function in the December 13 link
    # (crt0's winprobe_early_stack_top: the early stack ends where .data objects start).
    others = sorted(r[-1] for r in rows if int(r[0], 16) == rec and r[-1] != RECORD)
    before = {(f, pc, w) for f, ins in field_funcs.items() for pc, w, op, _ in ins if op == '.word'}
    words = [(f, pc, w) for f, ins in funcs.items() for pc, w, op, _ in ins if op == '.word' and rec <= w < rec + 32]
    shared = [x for x in words if x[2] == rec and others and x in before and x[0] not in USERS]
    refs = sorted({f for f, pc, w in words if (f, pc, w) not in shared})
    require(refs == list(USERS), f'record referenced from {refs}: {[(f, hex(pc), hex(w)) for f, pc, w in words]}')
    require(not any(op in ('movw', 'movt') for f in refs for _, _, op, _ in funcs[f]), 'MOVW/MOVT in a record user')
    return dict(address=hex(rec), size=32, symbol_type='D',
                placement='inside __image_copy_start..__image_copy_end, below diagnostic_media',
                raw_bytes='00 x 4, ff x 28', literal_references=refs, movw_movt_in_users=False,
                other_symbols_at_address=others,
                early_stack=dict(top=hex(top), region=[hex(top - 0x40000), hex(top)], symbols_in_region=inside,
                                 overlap=False,
                                 note='build/mocha15035-storage/objects/stack.S: .space 0x40000 then the label; '
                                      'crt0 (patches/0004) starts the stack at the label, growing down; the '
                                      'record starts at or above it'),
                same_address_literals_unchanged_from_field_link=[dict(function=f, pc=hex(pc), word=hex(w))
                                                                 for f, pc, w in shared])


def observer_checks(stage, sym, funcs, control_callers):
    """As ../cpu-ap-field observer_checks(), with the probe's print order and text."""
    raw = (stage / 'firmware.bin').read_bytes()

    def at(name, n):
        off = sym[name] - sym['_start']
        require(0 <= off <= len(raw) - n, 'symbol outside the raw image: ' + name)
        return raw[off:off + n]

    def branches(fn):
        return [(pc, op, m[1]) for pc, _, op, args in funcs[fn] if op.startswith('b')
                and (m := re.search(r'<([^>+]+)(?:\+0x[0-9a-f]+)?>', args)) and m[1] != fn]

    require(all('__wrap_' + x in sym for x in fw.WRAP) and not any(k.startswith('mocha_mp_') for k in sym) and
            not {'legacy_card_main_loop', 'start_windows', 'start_checked_sd', 'probe_write'} & sym.keys(),
            'unexpected MP query or physical-media entry')
    for guard in ('__wrap_blk_dwrite', '__wrap_blk_derase'):
        require(at(guard, 8) == bytes.fromhex('0000a0e31eff2fe1'), 'physical block guard differs')
    require(all(m in raw for m in MARKERS) and b'/EFI/BOOT/BOOTARM.EFI\0' in raw and b'blkmap %d:1\0' in raw,
            'observer text or guarded boot path missing')

    main = branches('__wrap_main_loop')
    chain, idx = [], 0
    for target in (*mp.SOURCE_CHAIN[:-1], 'video_sync_all', 'mocha_show_ap_facts'):
        while idx < len(main) and main[idx][2] != target:
            idx += 1
        require(idx < len(main), 'missing linked __wrap_main_loop -> ' + target)
        chain.append(dict(caller='__wrap_main_loop', pc=hex(main[idx][0]), callee=target, target=hex(sym[target])))
        idx += 1
    targets = [t for _, _, t in main]
    require(targets.count('mocha_show_ap_facts') == 1 and 'do_bootefi_exec' not in targets,
            'the launcher still reaches do_bootefi_exec or calls the observer twice')
    callers = ab.callers_of(funcs, 'do_bootefi_exec')
    require('__wrap_main_loop' in control_callers and callers == sorted(set(control_callers) - {'__wrap_main_loop'}),
            f'do_bootefi_exec called from {callers}')
    require(ab.callers_of(funcs, 'mocha_show_ap_facts') == ['__wrap_main_loop'] and
            ab.callers_of(funcs, 'mocha_board_facts') == ['mocha_show_ap_facts'], 'observer or reader callers')

    code = [i for i in funcs['mocha_show_ap_facts'] if i[2] != '.word']
    calls = [t for _, op, t in branches('mocha_show_ap_facts') if op == 'bl']
    require(len(calls) == len(branches('mocha_show_ap_facts')) and set(calls) == set(OBSERVER_CALLS) and
            calls[:6] == ['puts', 'printf', 'printf', 'puts', 'video_sync_all', 'mocha_board_facts'] and
            calls[-1] == 'video_sync_all' and set(calls[6:-1]) == {'puts', 'printf'}, f'observer calls {calls}')
    ops = {i[2] for i in code}
    writes_pc = [i for i in code if re.match(r'pc\b', i[3]) or
                 (i[2].startswith(('ldm', 'pop')) and re.search(r'\bpc\b', i[3]))]
    require(not af.OBSERVER_BANNED & ops and not writes_pc,
            f'observer uses {sorted(af.OBSERVER_BANNED & ops)} or writes pc')
    wfi = [i for i in code if i[2] == 'wfi']
    end = code[-1]
    require(len(wfi) == 1 and code[-2] is wfi[0] and end[2] == 'b' and int(end[3].split()[0], 16) == wfi[0][0],
            'the observer does not end in its single WFI loop')
    reader = funcs['mocha_board_facts']
    rops = sorted({i[2] for i in reader if i[2] != '.word'})
    require(rops and not af.READER_BANNED & set(rops) and not ab.direct_targets(reader, 'mocha_board_facts'),
            f'reader uses {sorted(af.READER_BANNED & set(rops))} or branches out')
    smc_ops = sorted({i[2] for i in funcs['mab_smc'] if i[2] != '.word'})
    return dict(launcher_chain=chain, do_bootefi_exec_callers=callers,
                do_bootefi_exec_callers_in_control=control_callers, observer_calls=calls,
                observer_halt=dict(wfi=hex(wfi[0][0]), branch=hex(end[0])), observer_opcodes=sorted(ops),
                reader_opcodes=rops, mab_smc_opcodes=smc_ops, physical_block_write_erase_return_zero=True)


def linked_layer(work, stage, sym, img, control_callers, field_funcs):
    """../cpu-ap-board linked_checks, then the observer and record checks; returns (results, one)."""
    linked, one = ab.linked_checks(stage, img, work / 'control.elf')
    funcs = ab.objdump_functions(stage / 'firmware.elf')
    return (linked, observer_checks(stage, sym, funcs, control_callers), record_checks(stage, funcs, field_funcs)), one


# ---- mutations -----------------------------------------------------------------------------------
SMC_ASM = ('\t\tasm volatile(".arch_extension sec\\n\\tsmc\\t#0"\n\t\t\t     : "+r"(r0), "+r"(r1), "+r"(r2)\n'
           '\t\t\t     : : "r3", "ip", "lr", "memory", "cc");\n')
RECORD_PRINTS = ('\tprintf("smc calls=%08x fn=%08x a1=%08x a2=%08x cpsr=%08x\\n", s[0], s[1], s[2], s[3], s[4]);\n'
                 '\tprintf("smc out r0=%08x r1=%08x r2=%08x sum=%08x\\n", s[5], s[6], s[7], ssum);\n')
NEW_MUTATIONS = [
    ('record written before the call (r0 slot holds fn)', 'ap-board.c',
     [('\t\tasm volatile(".arch_extension sec', '\t\tmocha_ap_smc[5] = r0;\n\t\tasm volatile(".arch_extension sec'),
      ('\tmocha_ap_smc[5] = out0;\n', '')]),
    ('record keeps r1 in the r0 slot', 'ap-board.c', [('\tmocha_ap_smc[5] = out0;', '\tmocha_ap_smc[5] = out1;')]),
    ('mab_smc issues the call twice', 'ap-board.c', [('\t\tout0 = r0;\n', SMC_ASM + '\t\tout0 = r0;\n')]),
    ('mab_smc returns 0 whatever the call returned', 'ap-board.c', [('\treturn out0;\n}', '\treturn 0;\n}')]),
    ('record left uninitialised (.bss)', 'ap-board.c',
     [('u32 mocha_ap_smc[8] = { 0, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u };', 'u32 mocha_ap_smc[8];')]),
    ('record sum skips the last word', 'observe.h',
     [('\t\tssum = (ssum << 1 | ssum >> 31) ^ s[j];',
       '\t\tif (j < MOCHA_AP_SMC - 1)\n\t\t\tssum = (ssum << 1 | ssum >> 31) ^ s[j];')]),
    ('record printed after the board facts are read', 'observe.h',
     [(RECORD_PRINTS + '\tputs("reading', '\tputs("reading'),
      ('\tmocha_board_facts(f);\n', '\tmocha_board_facts(f);\n' + RECORD_PRINTS)]),
    ('observer clears the record after reading it', 'observe.h',
     [('\tprintf("smc calls=', '\tmocha_ap_smc[0] = 0;\n\tprintf("smc calls=')]),
]
MUTATIONS = [*af.MUTATIONS, *NEW_MUTATIONS]


def mutations(work, control_inputs, wrappers, img, dt, control_callers, files, probe_inputs, want_ab, field_funcs):
    """Each mutation relinked; the publisher replay, the observer replay or the linked checks must reject it."""
    out = []
    for i, (label, name, edits) in enumerate(MUTATIONS):
        changed = dict(files)
        for old, new in edits:
            require(changed[name].count(old) == 1, f'mutation anchor missing: {label}')
            changed[name] = changed[name].replace(old, new)
        tag = f'mut{i}'
        if name == 'ap-board.c':
            _, (obj, _), ap_inputs, _ = ab.link(work, control_inputs, wrappers, img, {'ap-board.c': changed[name]}, tag)
        else:
            obj, ap_inputs = None, probe_inputs
        stage, _, _, sym, nm = af.link_field(work, ap_inputs, wrappers,
                                             {k: v for k, v in changed.items() if k != 'ap-board.c'}, tag)
        verdict, one = dict(mutation=label, file=name), None
        try:
            _, one = linked_layer(work, stage, sym, img, control_callers, field_funcs)
            verdict['linked_checks'] = None
        except (ValueError, ab.replay.Failure) as exc:
            verdict['linked_checks'] = str(exc)[:300]
            with contextlib.suppress(ValueError, ab.replay.Failure):
                _, one = ab.linked_checks(stage, img, work / 'control.elf')
        p = pr.fr.Linked((stage / 'firmware.bin').read_bytes(), nm)
        try:
            pr.replay_all(p)
            verdict['observer_replay'] = None
        except (ValueError, ab.replay.Failure) as exc:
            verdict['observer_replay'] = str(exc)[:300]
        if obj is None:
            verdict['publisher_replay'] = 'not run: ap-publisher.o is the probe object'
        elif one is None:
            verdict['publisher_replay'] = 'not run: the glue symbols did not pass ../cpu-ap-board linked_checks'
        else:
            try:
                pr.publisher_replay(ab.replay, ab.replay_linked(stage, nm, dt, img, one), p, want_ab['replay'])
                verdict['publisher_replay'] = None
            except (ValueError, ab.replay.Failure) as exc:
                verdict['publisher_replay'] = str(exc)[:300]
        if all(verdict[k] is None or str(verdict[k]).startswith('not run')
               for k in ('linked_checks', 'observer_replay', 'publisher_replay')):
            raise SystemExit(f'FAIL: mutation survived: {label}')
        out.append(verdict)
        shutil.rmtree(stage)
    return out


LIMITS = [
    'Host link, object, symbol and Unicorn checks only. No boot image was packed by this script; nothing ran '
    'on a device.',
    'The monitor is a model in the publisher replay: it returns what each scenario says. The replay shows that '
    'the record and the screen carry whatever the call returned; it cannot predict what the board returns.',
    'The record holds the registers as mab_smc() has them after the SMC instruction returned to it. If the call '
    'does not return, nothing after it runs and the screen stops before the observer (a stop condition).',
    'The publisher replay has the limits of ../cpu-ap-board (its receipt lists them); the observer replay '
    'values and records are synthetic, not predictions.',
    'References to the record are found through literal words; the two users have no MOVW/MOVT. One crt0 '
    'literal has the same value: winprobe_early_stack_top, the end of the pre-relocation stack, which is where '
    '.data objects start (mocha_ap_early on December 13); it is accepted only because the same word sits at '
    'the same pc in the December 13 link and another symbol is defined at that address.',
    'Screen rows [inference]: the probe screen has one line more than the December 13 one (the observer block '
    'is 19 lines instead of 18). Whether the top line then scrolls away depends on the console size, which '
    'was not measured.',
]


def build(work, mutate=True):
    for path, digest in PINS.items():
        require(sha(mp.regular(path)) == digest, f'pinned input changed: {path}')
    img = ab.images(work)
    control_inputs, wrappers, dt, _ = mp.prepare_control(work)
    control_callers = ab.callers_of(ab.objdump_functions(work / 'control.elf'), 'do_bootefi_exec')

    ap_inputs, want_ab = af.link_ap(work, control_inputs, wrappers, img)            # 1: ../cpu-ap-board
    want_af = json.loads(AF_RECEIPT.read_text())
    fstage, _, fobjects, _, fnm = af.link_field(work, ap_inputs, wrappers, af.texts(), 'field')
    require(sha(fstage / 'firmware.bin') == want_af['link']['raw_sha256'] and
            hashlib.sha256(fnm.encode()).hexdigest() == want_af['link']['map_sha256'] and
            all(want_af['link'][k] == v for k, v in fobjects.items()),
            'the field link does not reproduce ../cpu-ap-field/receipt.json')         # 2: December 13 image
    field_pub, field_early = work / 'ap-publisher-firmware.o', work / 'ap-early-firmware.o'

    board, texts = probe_board(), probe_texts()                                       # 3: the probe
    pstaged, (pobj, pearly), pinputs, _ = ab.link(work, control_inputs, wrappers, img, {'ap-board.c': board},
                                                  'probe')
    stage, inputs, objects, sym, nm = af.link_field(work, pinputs, wrappers, texts, 'probe')
    require(objects['facts_object_sha256'] == af.dec12_reader(), 'facts.o differs from the December 12 reader')
    diff = minimal_diff(field_pub, field_early, fstage, pobj, pearly, stage)
    field_funcs = ab.objdump_functions(fstage / 'firmware.elf')
    (linked, observed, record), one = linked_layer(work, stage, sym, img, control_callers, field_funcs)
    p = pr.fr.Linked((stage / 'firmware.bin').read_bytes(), nm)
    publisher = pr.publisher_replay(ab.replay, ab.replay_linked(stage, nm, dt, img, one), p, want_ab['replay'])
    replayed = pr.replay_all(p)
    rows = dict(field_observer=len(pr.fr.screen(pr.FIXTURES['distinct'])),
                probe_observer=len(pr.screen(pr.FIXTURES['distinct'], pr.RECORDS['refused'])))
    require(rows['probe_observer'] == rows['field_observer'] + 1, f'observer lines {rows}')
    names = ('_start', 'diagnostic_media', 'diagnostic_media_end', '_end', '__wrap_main_loop', 'mocha_show_ap_facts',
             'mocha_board_facts', 'winprobe_install_acpi', 'winprobe_remove_acpi', 'mach_cpu_init', 'mab_smc', RECORD,
             'do_bootefi_exec', 'puts', 'printf', 'video_sync_all')
    result = dict(
        schema='mocha-ap-smcret-link/1',
        status='Host link and replay only. No boot image was packed by this script; nothing ran on a device.',
        sources={str(x.relative_to(ROOT)): sha(x) for x in (HERE / 'build.py', HERE / 'replay.py', OBSERVER)},
        pinned_inputs={str(x.relative_to(ROOT)): d for x, d in
                       sorted({**PINS, **SCRIPTS, **pr.PINNED}.items(), key=lambda x: str(x[0]))},
        reproduced=dict(
            cpu_ap_board=dict(receipt=str(af.AB_RECEIPT.relative_to(ROOT)), raw_sha256=want_ab['link']['raw_sha256']),
            cpu_ap_field=dict(receipt=str(AF_RECEIPT.relative_to(ROOT)), raw_sha256=want_af['link']['raw_sha256'],
                              note='the link inside the image that ran on the board on 2026-12-13')),
        edits=dict(ap_board_c=dict(source=str(ab.BOARD_C.relative_to(ROOT)), replaced='mab_smc() and its comment',
                                   old_sha256=hashlib.sha256(OLD_SMC.encode()).hexdigest(),
                                   new_sha256=hashlib.sha256(NEW_SMC.encode()).hexdigest(),
                                   staged_sha256=hashlib.sha256(board.encode()).hexdigest()),
                   observe_h=dict(source=str(OBSERVER.relative_to(ROOT)), sha256=sha(OBSERVER),
                                  replaces=str(af.OBSERVER.relative_to(ROOT)))),
        ap_link=dict(inputs=len(pinputs), staged=pstaged, publisher_object_sha256=sha(pobj),
                     early_object_sha256=sha(pearly)),
        link=dict(inputs=len(inputs), raw_sha256=sha(stage / 'firmware.bin'),
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest(), **objects),
        object_comparison=diff,
        symbols={k: hex(sym[k]) for k in names},
        ap_linked_checks=linked, observer_checks=observed, record_checks=record,
        publisher_replay=publisher, observer_replay=replayed, observer_screen_lines=rows,
        judge_selftest=pr.selftest(), limits=LIMITS)
    if mutate:
        files = dict(texts, **{'ap-board.c': board})
        result['mutations'] = mutations(work, control_inputs, wrappers, img, dt, control_callers, files, pinputs,
                                        want_ab, field_funcs)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--no-mutations', action='store_true')
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-ap-smcret-', dir='/var/tmp') as tmp, \
            contextlib.redirect_stdout(sys.stderr):           # the firmware helpers print progress
        result = build(Path(tmp), mutate=not args.no_mutations)
    text = json.dumps(result, indent=2) + '\n'
    if args.verify:
        require(not args.no_mutations, '--verify runs the mutations')
        require(RECEIPT.is_file() and RECEIPT.read_text() == text, 'receipt.json differs')
        print('OK: %d+%d publisher scenarios, %d observer runs, %d mutations rejected; raw %s' % (
            result['publisher_replay']['base_scenarios'], len(result['publisher_replay']['extra']),
            len(result['observer_replay']['cases']), len(result['mutations']), result['link']['raw_sha256'][:16]))
    elif args.write:
        require(not args.no_mutations and not RECEIPT.exists(), 'receipt.json exists or mutations skipped')
        RECEIPT.open('x').write(text)
        print('wrote', RECEIPT)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
