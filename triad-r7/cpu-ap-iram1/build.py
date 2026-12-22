#!/usr/bin/python3 -B
"""Offline link of the CPU1 IRAM-entry test (PLAN.md). Never packs; nothing here runs on a device.

The image is the 2026-12-13 12:18 gate image (../cpu-ap-field) with three
changes, applied here as exact text edits to staged copies; no file of another
module is changed:
  - ap-board.c, mab_smc() only (replacing the original function, as
    ../cpu-ap-smcret, ../cpu-ap-smcarg and ../cpu-ap-smcpub do): the 256 bytes
    at IRAM 0x40000000 are saved into the record as a checksum and two words,
    then replaced by a 14-instruction trampoline, its mark, the entry literal
    (arg1: CPU0's parking page + 0x800, the unchanged ap-entry.S) and zeros,
    and read back. If the readback differs, no call is made and 1 is
    returned. Otherwise the launch call is issued once, as the public Linux
    Mocha caller issues it (PLAN.md §0): r1 = 0x40000000, r2 = arg2,
    r3-r7 = 0; then IRAM is compared with the design again, and r0 is
    returned only if nothing changed (1 otherwise). The trampoline records
    MPIDR, CPSR and SCTLR in its core's 16-byte slot at 0x40000080 + 16 * Aff0,
    writes its mark last and branches to the entry literal; it changes no CPU
    state. The 256 bytes stay in IRAM until power-off;
  - ap-retain.c, one line of mar_cores(): generation 0 for CPU2 and CPU3, so
    ../cpu-ap-launch configures, prepares and powers CPU1 only, and the gate
    reports CPU2 and CPU3 as BAD_CONFIG;
  - observe.h (this directory): the record, the IRAM slots of CPU1-3 (read
    only), then the 27 read-only values of December 12.

One scratch directory, in this order:
  1. ../cpu-ap-board's link, which must reproduce its receipt (and the
     resident and ap-entry images it lists);
  2. ../cpu-ap-field's field link, which must reproduce its receipt: the image
     that ran on the board at 12:18 on December 13;
  3. ../cpu-ap-smcpub's probe link, which must reproduce its receipt: the link
     inside the packed image that has not run on the board yet;
  4. this image's AP link and field link.
Checks on this image:
  - the trampoline: TRAMP_S below assembled here must give the words of
    replay.TRAMP and of the linked constant (60 bytes, read only, used only by
    mab_smc); objdump of the 256-byte design lists only the expected
    instructions; replay.tramp_unit() runs it alone;
  - object comparison with link 2: in ap-publisher.o only mab_smc and the
    function mar_cores() is inlined into change, and only the trampoline
    constant and the record are added; in the launcher object only the
    observer changes; ap-early.o and facts.o are byte-identical;
  - ../cpu-ap-board linked_checks(): one SMC in the firmware, in mab_smc;
  - record: one 64-byte .data object, initial bytes (00 x 4 + ff x 28) x 2,
    referenced only from mab_smc and the observer through literal words;
  - observer: as ../cpu-ap-smcpub, with seven record lines;
  - replay.py: the publisher replay of ../cpu-ap-board's ten scenarios with
    this image's expectation and nine more, each with IRAM, the record and
    the photo verdict and PLAN.md §5 row written down for it; the observer
    replay (four value fixtures x five records x three slot sets) with three
    reader patches; the judge self-test;
  - mutations (the 13 of ../cpu-ap-field and the new ones below), each
    relinked, must be rejected by the publisher replay, the observer replay or
    the linked checks.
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
    TRIAD / 'cpu-ap-smcpub/build.py': '36d4bc8ae798ac67fad9c68dc5a96d82ed40069c5c988e5d6125a95b2b059ed0',
}
for _path, _digest in SCRIPTS.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned script changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


pb = load('mocha_ap_smcpub_build_for_iram1', TRIAD / 'cpu-ap-smcpub/build.py')
ir = load('mocha_ap_iram1_replay', HERE / 'replay.py')
sa, sb, af, ab, mp, fw = pb.sa, pb.sb, pb.af, pb.ab, pb.mp, pb.fw
require, sha, run, pfx = sa.require, sa.sha, ab.run, ab.pfx

RECEIPT = HERE / 'receipt.json'
OBSERVER = HERE / 'observe.h'
PB_RECEIPT = TRIAD / 'cpu-ap-smcpub/receipt.json'
RETAIN = ab.rc.RETAIN
PINS = {
    **pb.PINS,
    PB_RECEIPT: 'd880d3ea04633a79b7b6044edf9211ce53357b0231793c30cf31841b15931ebb',
    pb.OBSERVER: 'ef28a6c6c39b394e3c090697002bdf4c75e9d457542b7ec4a592be3cbacdddb3',
    TRIAD / 'cpu-ap-smcpub/replay.py': '0f3854d8b520dc2350e15d0af50186831502931472a01bccecbff60b40133f98',
    RETAIN: '6ffdf6f7e213d919fc03336e06e572466237e276c7616762fe7efb06f58a9d1d',
}
RECORD, SIZE, TRAMP_SYMBOL = ir.RECORD, 4 * ir.WORDS, 'mab_iram_tramp'
USERS = ('mab_smc', 'mocha_show_ap_facts')

TRAMP_S = '''.syntax unified
.arch armv7-a
.arm
.section .text.tramp,"ax",%progbits
tramp:
    mrs   r1, cpsr                  @ entry CPSR, recorded, not changed
    mrc   p15, 0, r2, c1, c0, 0     @ SCTLR
    mrc   p15, 0, r3, c0, c0, 5     @ MPIDR
    and   r0, r3, #3                @ Aff0: one slot per core, never outside 0x80..0xbf
    adr   ip, slots
    add   ip, ip, r0, lsl #4
    str   r3, [ip, #4]
    str   r1, [ip, #8]
    str   r2, [ip, #12]
    ldr   r0, mark
    str   r0, [ip]                  @ the mark last
    dsb   sy
    ldr   r0, entry
    bx    r0
mark:
    .word 0x314d5254                @ "TRM1"
entry:
    .word 0                         @ written by CPU0: its parking page + 0x800
    .space 0x80 - (. - tramp)
slots:
    .space 0x40
    .space 0x100 - (. - tramp)
'''

IRAM_SMC = '''/*
 * CPU1 IRAM-entry test (../cpu-ap-iram1/PLAN.md): as the public Linux Mocha
 * caller does (arch/arm/mach-tegra/reset.c there), a small trampoline is
 * written to IRAM 0x40000000 and that address is registered: r1 = 0x40000000,
 * r2 = arg2, r3-r7 = 0. The trampoline records the MPIDR, CPSR and SCTLR of
 * the core that runs it in that core's 16-byte slot at 0x40000080 + 16 * Aff0
 * (mark last) and branches to arg1, the unchanged ap-entry.S at CPU0's
 * parking page + 0x800. It changes no CPU state. The 256 bytes stay in IRAM
 * until power-off.
 * mocha_ap_iram[0..7]: steps done, IRAM checksum before, IRAM words 0 and 1
 * before, readback differences, readback checksum, differences after the
 * call, entry address written. mocha_ap_iram[8..15]: calls, fn, arg1 as sent,
 * arg2, CPSR before the call, r0-r2 as the call returned them. Initialised
 * .data, copied by relocation like mocha_ap_early; only mab_smc() writes it.
 * Returns 1 without a call if the readback differs, 1 if IRAM changed during
 * the call, otherwise r0: 0 lets the launch flow power the cores it has
 * configured (CPU1 only: ap-retain.c as staged).
 */
#define MAB_IRAM		0x40000000u
#define MAB_IRAM_WORDS		64
#define MAB_TRAMP_WORDS		15	/* 14 instructions and the mark; then the entry literal */
#define MAB_IRAM_WORD(i, entry)	((i) < MAB_TRAMP_WORDS ? mab_iram_tramp[i] : \\
				 (i) == MAB_TRAMP_WORDS ? (entry) : 0)
extern u32 mocha_ap_iram[16];
u32 mocha_ap_iram[16] = {
	0, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u,
	0, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u,
};

/* build.py assembles its TRAMP_S and requires these words. ARM state, MMU off. */
static const u32 mab_iram_tramp[MAB_TRAMP_WORDS] = {
	0xe10f1000,	/* mrs   r1, cpsr */
	0xee112f10,	/* mrc   p15, 0, r2, c1, c0, 0 (SCTLR) */
	0xee103fb0,	/* mrc   p15, 0, r3, c0, c0, 5 (MPIDR) */
	0xe2030003,	/* and   r0, r3, #3 */
	0xe28fc068,	/* adr   ip, slots (+0x80) */
	0xe08cc200,	/* add   ip, ip, r0, lsl #4 */
	0xe58c3004,	/* str   r3, [ip, #4] */
	0xe58c1008,	/* str   r1, [ip, #8] */
	0xe58c200c,	/* str   r2, [ip, #12] */
	0xe59f000c,	/* ldr   r0, mark */
	0xe58c0000,	/* str   r0, [ip] */
	0xf57ff04f,	/* dsb   sy */
	0xe59f0004,	/* ldr   r0, entry */
	0xe12fff10,	/* bx    r0 */
	0x314d5254,	/* mark "TRM1" */
};

MAB_FN u32 mab_smc(void *ctx, u32 fn, u32 arg1, u32 arg2)
{
	volatile u32 *iram = (volatile u32 *)MAB_IRAM;
	u32 *io = mocha_ap_iram, *rec = &mocha_ap_iram[8];
	u32 sum = 0, bad = 0, calls = rec[0], cpsr, out0, out1, out2;

	(void)ctx;
	for (u32 i = 0; i < MAB_IRAM_WORDS; ++i) {
		u32 w = iram[i];

		if (i < 2)
			io[2 + i] = w;
		sum = (sum << 1 | sum >> 31) ^ w;
	}
	io[1] = sum;
	io[0] = 1;
	for (u32 i = 0; i < MAB_IRAM_WORDS; ++i)
		iram[i] = MAB_IRAM_WORD(i, arg1);
	asm volatile("dsb" : : : "memory");
	sum = 0;
	for (u32 i = 0; i < MAB_IRAM_WORDS; ++i) {
		u32 w = iram[i];

		bad += w != MAB_IRAM_WORD(i, arg1);
		sum = (sum << 1 | sum >> 31) ^ w;
	}
	io[4] = bad;
	io[5] = sum;
	io[7] = arg1;
	io[0] = 2;
	if (bad)
		return 1;	/* trampoline not in place: no call, no core powered */
	asm volatile("dsb" : : : "memory");
	asm volatile("mrs %0, cpsr" : "=r"(cpsr));
	{
		register u32 r0 asm("r0") = fn;
		register u32 r1 asm("r1") = MAB_IRAM;
		register u32 r2 asm("r2") = arg2;
		register u32 r3 asm("r3") = 0;
		register u32 r4 asm("r4") = 0;
		register u32 r5 asm("r5") = 0;
		register u32 r6 asm("r6") = 0;
		register u32 r7 asm("r7") = 0;

		asm volatile(".arch_extension sec\\n\\tsmc\\t#0"
			     : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3),
			       "+r"(r4), "+r"(r5), "+r"(r6), "+r"(r7)
			     : : "ip", "lr", "memory", "cc");
		out0 = r0;
		out1 = r1;
		out2 = r2;
	}
	rec[0] = calls + 1;
	rec[1] = fn;
	rec[2] = MAB_IRAM;
	rec[3] = arg2;
	rec[4] = cpsr;
	rec[5] = out0;
	rec[6] = out1;
	rec[7] = out2;
	io[0] = 3;
	bad = 0;
	for (u32 i = 0; i < MAB_IRAM_WORDS; ++i)
		bad += iram[i] != MAB_IRAM_WORD(i, arg1);
	io[6] = bad;
	io[0] = 4;
	return bad ? 1 : out0;	/* 0 only if the call returned 0 and the trampoline is intact */
}
'''
OLD_CORES = '\t\tcores[n].generation = n ? MAR_GENERATION | n : 0;\n'
NEW_CORES = ('\t\t/* CPU1 only (../cpu-ap-iram1/PLAN.md §2.3): 0 leaves CPU2 and CPU3 unconfigured. */\n'
             '\t\tcores[n].generation = n == 1 ? MAR_GENERATION | n : 0;\n')
MARKERS = (b'Mocha R7 | IRAM entry, CPU1 only, then board facts (read only)\n\0',
           b'iram steps=%08x before=%08x w0=%08x w1=%08x\n\0',
           b'iram bad=%08x tramp=%08x later=%08x entry=%08x sum=%08x\n\0',
           b'smc calls=%08x fn=%08x a1=%08x a2=%08x cpsr=%08x\n\0',
           b'smc out r0=%08x r1=%08x r2=%08x sum=%08x\n\0',
           b'entry1 mark=%08x mpidr=%08x cpsr=%08x sctlr=%08x\n\0',
           b'entry2 mark=%08x mpidr=%08x cpsr=%08x sctlr=%08x\n\0',
           b'entry3 mark=%08x mpidr=%08x cpsr=%08x sctlr=%08x sum=%08x\n\0',
           b'reading 21 registers and 6 CPU values\n\0', b'begin schema=board-facts/1\n\0',
           b'end result=read sum=%08x\n\0',
           b'Mocha R7 | CPU1 test done | Windows will not start | hold power to turn off\n\0',
           b'Windows loader verified at %s (%lu bytes RAM); not starting it\n\0')


def iram_board():
    text = mp.regular(ab.BOARD_C).read_text()
    require(text.count(sb.OLD_SMC) == 1, 'mab_smc() in ap-board.c changed')
    return text.replace(sb.OLD_SMC, IRAM_SMC)


def iram_retain():
    text = mp.regular(RETAIN).read_text()
    require(text.count(OLD_CORES) == 1, 'mar_cores() in ap-retain.c changed')
    return text.replace(OLD_CORES, NEW_CORES)


def iram_texts():
    """The field image's staged launcher and reader, with this directory's observer."""
    return dict(af.texts(), **{'observe.h': mp.regular(OBSERVER).read_text()})


def tramp_assembled(work):
    """TRAMP_S assembled and dumped: the 256 bytes as words, and its instructions as objdump lists them."""
    src, obj, raw = work / 'tramp.S', work / 'tramp.o', work / 'tramp.bin'
    src.write_text(TRAMP_S)
    run([pfx + 'as', '-o', str(obj), str(src)])
    run([pfx + 'objcopy', '-O', 'binary', '-j', '.text.tramp', str(obj), str(raw)])
    data = raw.read_bytes()
    words = list(struct.unpack('<%dI' % (len(data) // 4), data))
    require(len(data) == 4 * ir.IRAM_WORDS and words == ir.design(0),
            f'assembled trampoline {[hex(w) for w in words[:16]]} is not replay.TRAMP, entry 0, zeros')
    ops = [line.split('\t')[2].split()[0] for line in run([pfx + 'objdump', '-d', str(obj)]).splitlines()
           if re.match(r'\s+[0-9a-f]+:\t[0-9a-f]{8} \t', line)][:ir.CODE]
    require(ops == ['mrs', 'mrc', 'mrc', 'and', 'add', 'add', 'str', 'str', 'str', 'ldr', 'str', 'dsb', 'ldr', 'bx'],
            f'trampoline instructions {ops}')
    return dict(source_sha256=hashlib.sha256(TRAMP_S.encode()).hexdigest(), bytes=len(data),
                image_with_entry_0_sha256=hashlib.sha256(data).hexdigest(), instructions=ops,
                words=['%08x' % w for w in words[:ir.ENTRY_WORD + 1]])


def tramp_checks(stage, funcs):
    """The linked constant: 60 bytes, read only, used only by mab_smc, holding replay.TRAMP."""
    raw = (stage / 'firmware.bin').read_bytes()
    rows = sb.nm_rows(stage / 'firmware.elf')
    at = {r[-1]: int(r[0], 16) for r in rows}
    hits = [r for r in rows if len(r) == 4 and r[3] == TRAMP_SYMBOL]
    require(len(hits) == 1 and hits[0][2] in ('r', 'R') and int(hits[0][1], 16) == 4 * len(ir.TRAMP),
            f'trampoline symbol {hits}')
    addr = int(hits[0][0], 16)
    words = list(struct.unpack('<%dI' % len(ir.TRAMP), raw[addr - at['_start']:][:4 * len(ir.TRAMP)]))
    require(words == ir.TRAMP, f'linked trampoline words {[hex(w) for w in words]}')
    end = addr + 4 * len(ir.TRAMP)
    users = sorted({f for f, ins in funcs.items() for _, w, op, _ in ins if op == '.word' and addr <= w < end})
    require(users == ['mab_smc'], f'trampoline referenced from {users}')
    return dict(symbol=TRAMP_SYMBOL, address=hex(addr), bytes=4 * len(ir.TRAMP), literal_references=users)


def record_checks(stage, funcs, field_funcs):
    """As ../cpu-ap-smcarg record_checks(), for this 64-byte record."""
    elf, raw = stage / 'firmware.elf', (stage / 'firmware.bin').read_bytes()
    rows = sb.nm_rows(elf)
    at = {r[-1]: int(r[0], 16) for r in rows}
    hits = [r for r in rows if len(r) == 4 and r[3] == RECORD]
    require(len(hits) == 1 and hits[0][2] == 'D' and int(hits[0][1], 16) == SIZE, f'record symbol {hits}')
    rec = int(hits[0][0], 16)
    require(at['__image_copy_start'] <= rec and rec + SIZE <= at['__image_copy_end'] and
            rec + SIZE <= at['diagnostic_media'], 'record outside the relocated image or not below the RAM disk')
    require(raw[rec - at['_start']:][:SIZE] == (bytes(4) + b'\xff' * 28) * 2, 'record initial bytes')
    top = at['winprobe_early_stack_top']           # build/mocha15035-storage/objects/stack.S, patches/0004
    inside = [r[-1] for r in rows if top - 0x40000 <= int(r[0], 16) < top]
    require(not inside and rec >= top, f'record inside the pre-relocation stack, or symbols in it: {inside}')
    others = sorted(r[-1] for r in rows if int(r[0], 16) == rec and r[-1] != RECORD)
    before = {(f, pc, w) for f, ins in field_funcs.items() for pc, w, op, _ in ins if op == '.word'}
    words = [(f, pc, w) for f, ins in funcs.items() for pc, w, op, _ in ins
             if op == '.word' and rec <= w < rec + SIZE]
    shared = [x for x in words if x[2] == rec and others and x in before and x[0] not in USERS]
    refs = sorted({f for f, pc, w in words if (f, pc, w) not in shared})
    require(refs == sorted(USERS), f'record referenced from {refs}: {[(f, hex(pc), hex(w)) for f, pc, w in words]}')
    require(not any(op in ('movw', 'movt') for f in refs for _, _, op, _ in funcs[f]), 'MOVW/MOVT in a record user')
    smc = [i for i in funcs['mab_smc'] if i[2] == 'smc']
    require(len(smc) == 1, f'mab_smc has {len(smc)} SMC instructions')
    return dict(address=hex(rec), size=SIZE, symbol_type='D',
                placement='inside __image_copy_start..__image_copy_end, below diagnostic_media',
                raw_bytes='(00 x 4, ff x 28) x 2', literal_references=refs, movw_movt_in_users=False,
                other_symbols_at_address=others, smc_instructions_in_mab_smc=1,
                early_stack=dict(top=hex(top), region=[hex(top - 0x40000), hex(top)], symbols_in_region=inside,
                                 overlap=False),
                same_address_literals_unchanged_from_field_link=[dict(function=f, pc=hex(pc), word=hex(w))
                                                                 for f, pc, w in shared])


def observer_checks(stage, sym, funcs, control_callers):
    """As ../cpu-ap-smcpub observer_checks(), with this observer's text and seven record lines."""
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
    head = calls.index('mocha_board_facts') if 'mocha_board_facts' in calls else -1
    require(len(calls) == len(branches('mocha_show_ap_facts')) and set(calls) == set(sb.OBSERVER_CALLS) and
            calls[0] == 'puts' and calls[head - 2:head + 1] == ['puts', 'video_sync_all', 'mocha_board_facts'] and
            calls[1:head - 2] == ['printf'] * ir.LINES and
            calls[-1] == 'video_sync_all' and set(calls[head + 1:-1]) == {'puts', 'printf'},
            f'observer calls {calls}')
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


PUB_CHANGED = ['.text.mab_smc', '.text.winprobe_install_acpi']      # mar_cores() is inlined into the latter
PUB_ADDED = ['.data.' + RECORD, '.rodata.' + TRAMP_SYMBOL]


def minimal_diff(ref_pub, ref_early, ref_stage, new_pub, new_early, new_stage):
    """Against the 12:18 field link: only mab_smc, mar_cores (inlined), the two new objects and the observer."""
    pub = sb.object_diff(ref_pub, new_pub)
    launcher = sb.object_diff(ref_stage / 'diagnostic-ap-field.o', new_stage / 'diagnostic-ap-field.o')
    require(pub['changed_sections'] == PUB_CHANGED and pub['added_sections'] == PUB_ADDED and
            not pub['removed_sections'] and pub['added_symbols'] == sorted([RECORD, TRAMP_SYMBOL]) and
            not pub['removed_symbols'], f'ap-publisher.o differs beyond mab_smc, mar_cores and the new objects: {pub}')
    require(launcher['changed_sections'] == ['.text.mocha_show_ap_facts'] and not launcher['added_sections'] and
            not launcher['removed_sections'] and not launcher['added_symbols'] and not launcher['removed_symbols'],
            f'the launcher object differs beyond the observer: {launcher}')
    same = dict(ap_early=sha(ref_early) == sha(new_early),
                facts=sha(ref_stage / 'facts.o') == sha(new_stage / 'facts.o'))
    require(all(same.values()), f'ap-early.o or facts.o differs: {same}')
    return dict(against='../cpu-ap-field field link (2026-12-13 12:18)', ap_publisher=pub, launcher=launcher,
                byte_identical=dict(ap_early_object=sha(new_early), facts_object=sha(new_stage / 'facts.o')))


def linked_layer(work, stage, sym, img, control_callers, field_funcs):
    """../cpu-ap-board linked_checks, then the observer, record and trampoline checks; returns (results, one)."""
    linked, one = ab.linked_checks(stage, img, work / 'control.elf')
    funcs = ab.objdump_functions(stage / 'firmware.elf')
    return (linked, observer_checks(stage, sym, funcs, control_callers),
            record_checks(stage, funcs, field_funcs), tramp_checks(stage, funcs)), one


# ---- mutations -----------------------------------------------------------------------------------
def new_mutations(observer):
    block = observer[observer.index('\tprintf("iram steps'):observer.index('\tputs("reading')]
    return [
        ('trampoline masks interrupts first (cpsid aif)', 'ap-board.c',
         [('0xe10f1000,\t/* mrs   r1, cpsr */', '0xf10c01c0,\t/* cpsid aif */')]),
        ("trampoline writes the next core's slot", 'ap-board.c',
         [('0xe08cc200,\t/* add   ip, ip, r0, lsl #4 */', '0xe08cc280,\t/* add   ip, ip, r0, lsl #5 */')]),
        ('entry literal is the IRAM address', 'ap-board.c', [('? (entry) : 0)', '? MAB_IRAM : 0)')]),
        ('r3 = 1 at the call', 'ap-board.c', [('register u32 r3 asm("r3") = 0;', 'register u32 r3 asm("r3") = 1;')]),
        ('r7 = arg1 at the call', 'ap-board.c',
         [('register u32 r7 asm("r7") = 0;', 'register u32 r7 asm("r7") = arg1;')]),
        ('registers the parking-page entry (arg1), not IRAM', 'ap-board.c',
         [('register u32 r1 asm("r1") = MAB_IRAM;', 'register u32 r1 asm("r1") = arg1;')]),
        ('returns 0 when the readback differs', 'ap-board.c',
         [('\t\treturn 1;\t/* trampoline not in place', '\t\treturn 0;\t/* trampoline not in place')]),
        ('the check after the call is ignored', 'ap-board.c',
         [('\treturn bad ? 1 : out0;', '\treturn out0;')]),
        ('returns 0 whatever the call returns', 'ap-board.c',
         [('\treturn bad ? 1 : out0;', '\treturn bad ? 1 : 0;')]),
        ('only the first 16 words written (slots not cleared)', 'ap-board.c',
         [('i < MAB_IRAM_WORDS; ++i)\n\t\tiram[i] = MAB_IRAM_WORD', 'i < 16; ++i)\n\t\tiram[i] = MAB_IRAM_WORD')]),
        ('IRAM written past 256 bytes', 'ap-board.c',
         [('i < MAB_IRAM_WORDS; ++i)\n\t\tiram[i] = MAB_IRAM_WORD', 'i <= MAB_IRAM_WORDS; ++i)\n\t\tiram[i] = MAB_IRAM_WORD')]),
        ('readback differences not counted', 'ap-board.c',
         [('bad += w != MAB_IRAM_WORD(i, arg1);', 'bad += 0 * w;')]),
        ('steps stop at 3', 'ap-board.c', [('\tio[0] = 4;\n', '\tio[0] = 3;\n')]),
        ('PWRGATE_TOGGLE written twice', 'ap-board.c',
         [('\tif (mab_pmc_ok(offset))\n\t\twritel(value, MAB_PMC + offset);\n',
           '\tif (mab_pmc_ok(offset)) {\n\t\twritel(value, MAB_PMC + offset);\n'
           '\t\twritel(value, MAB_PMC + offset);\n\t}\n')]),
        ('CPU2 configured as well', 'ap-retain.c',
         [('generation = n == 1 ? MAR_GENERATION', 'generation = n && n < 3 ? MAR_GENERATION')]),
        ('no AP configured (CPU0 only)', 'ap-retain.c',
         [('generation = n == 1 ? MAR_GENERATION', 'generation = n == 4 ? MAR_GENERATION')]),
        ('observer writes IRAM', 'observe.h',
         [('\tfor (int j = 0; j < MOCHA_IRAM_SLOT_WORDS; ++j)\n\t\te[j] = slot[j];',
           '\tfor (int j = 0; j < MOCHA_IRAM_SLOT_WORDS; ++j)\n\t\te[j] = slot[j];\n'
           '\t*(volatile u32 *)MOCHA_IRAM_SHOWN = 0;')]),
        ("observer shows CPU0's slot as entry1", 'observe.h',
         [('#define MOCHA_IRAM_SHOWN 0x40000090u', '#define MOCHA_IRAM_SHOWN 0x40000080u')]),
        ("entry1 shows CPU2's slot", 'observe.h', [('e[0], e[1], e[2], e[3]);', 'e[4], e[5], e[6], e[7]);')]),
        ('slot sum skips the last word', 'observe.h',
         [('j < MOCHA_IRAM_SLOT_WORDS; ++j)\n\t\tesum', 'j < MOCHA_IRAM_SLOT_WORDS - 1; ++j)\n\t\tesum')]),
        ('call sum skips the last word', 'observe.h',
         [('csum = (csum << 1 | csum >> 31) ^ s[8 + j];', 'csum = (csum << 1 | csum >> 31) ^ (j < 7 ? s[8 + j] : 0);')]),
        ('records printed after the board facts are read', 'observe.h',
         [(block + '\tputs("reading', '\tputs("reading'),
          ('\tmocha_board_facts(f);\n', '\tmocha_board_facts(f);\n' + block)]),
    ]


REJECTS = (ValueError, ab.replay.Failure, ir.uc.UcError)


def mutations(work, control_inputs, wrappers, img, dt, control_callers, files, new_inputs, want_ab, field_funcs):
    """Each mutation relinked; the publisher replay, the observer replay or the linked checks must reject it."""
    out = []
    for i, (label, name, edits) in enumerate([*af.MUTATIONS, *new_mutations(files['observe.h'])]):
        changed = dict(files)
        for old, new in edits:
            require(changed[name].count(old) == 1, f'mutation anchor missing: {label}')
            changed[name] = changed[name].replace(old, new)
        tag = f'mut{i}'
        if name in ('ap-board.c', 'ap-retain.c'):
            _, (obj, _), ap_inputs, _ = ab.link(work, control_inputs, wrappers, img,
                                                {k: changed[k] for k in ('ap-board.c', 'ap-retain.c')}, tag)
        else:
            obj, ap_inputs = None, new_inputs
        stage, _, _, sym, nm = af.link_field(work, ap_inputs, wrappers,
                                             {k: v for k, v in changed.items()
                                              if k not in ('ap-board.c', 'ap-retain.c')}, tag)
        verdict, one = dict(mutation=label, file=name), None
        try:
            _, one = linked_layer(work, stage, sym, img, control_callers, field_funcs)
            verdict['linked_checks'] = None
        except REJECTS as exc:
            verdict['linked_checks'] = str(exc)[:300]
            with contextlib.suppress(*REJECTS):
                _, one = ab.linked_checks(stage, img, work / 'control.elf')
        p = ir.fr.Linked((stage / 'firmware.bin').read_bytes(), nm)
        try:
            ir.replay_all(p)
            verdict['observer_replay'] = None
        except REJECTS as exc:
            verdict['observer_replay'] = str(exc)[:300]
        if obj is None:
            verdict['publisher_replay'] = 'not run: ap-publisher.o is this image\'s object'
        elif one is None:
            verdict['publisher_replay'] = 'not run: the glue symbols did not pass ../cpu-ap-board linked_checks'
        else:
            try:
                ir.publisher_replay(ab.replay, ab.replay_linked(stage, nm, dt, img, one), p, want_ab['replay'])
                verdict['publisher_replay'] = None
            except REJECTS as exc:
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
    'The caller conditions copied are those of the public Linux 6.12 Mocha port (PLAN.md §0): r1 = 0x40000000 '
    'with code there, r2 = 0, r3-r7 = 0, power by the PMC only. That this hands CPU1 to the trampoline on this '
    'board is an inference from that source and its published four-core result, not a reading; it is what this '
    'test measures.',
    'The call is a model in the publisher replay: it answers as each scenario says, and a core powered after an '
    'answer of 0 starts at the address in r1 in the scenario\'s entry state (default: SVC with A, I and F masked, '
    'MMU and caches off, MPIDR 0x80000000 | n). The replay shows what this image does for each answer and entry '
    'state; it cannot predict what the board does.',
    'No core is powered unless the call returned 0 and IRAM still held the design after it (source and publisher '
    'replay; mutations that return 0 otherwise are rejected). Only CPU1 is ever configured: one PWRGATE_TOGGLE '
    'write of 0x109 at most in every scenario.',
    'IRAM is modelled as plain memory (or, in one scenario, memory that ignores writes, and in one, memory that '
    'changes during the call). U-Boot maps IRAM uncached (build/u-boot-src/arch/arm/lib/cache-cp15.c mmu_setup), '
    'so no cache maintenance is done for it; the AP writes its slot with caches off. What else may use the '
    'first 256 bytes of IRAM after this image wrote them is not modelled; U-Boot reads IRAM only in its early '
    'get_odmdata() (arch/arm/mach-tegra/ap.c), before this code runs.',
    'The trampoline records the state it finds and changes none; ap-entry.S and the resident are byte-identical '
    'to the 12:18 image (../cpu-ap-board images), so their own checks decide whether CPU1 goes on.',
    'The record holds the registers as mab_smc() has them after the SMC instruction returned to it. If the call '
    'does not return, nothing after it runs and the screen stops before the observer (a stop condition).',
    'The publisher replay has the limits of ../cpu-ap-board (its receipt lists them); the observer replay '
    'values, records and slots are synthetic, not predictions.',
    'References to the record are found through literal words; the two users have no MOVW/MOVT.',
    'Screen rows: the observer block has one line more than on 14:33 and the WINPROBE block one GICC line more '
    '(the photo of 14:33 had more than a third of the screen free below the last line); every line is at most '
    '78 characters (the console is 96 columns, ../cpu-ap-smcpub/README.md §10.3).',
]


def build(work, mutate=True):
    for path, digest in PINS.items():
        require(sha(mp.regular(path)) == digest, f'pinned input changed: {path}')
    img = ab.images(work)
    control_inputs, wrappers, dt, _ = mp.prepare_control(work)
    control_callers = ab.callers_of(ab.objdump_functions(work / 'control.elf'), 'do_bootefi_exec')

    ap_inputs, want_ab = af.link_ap(work, control_inputs, wrappers, img)            # 1: ../cpu-ap-board
    require(hashlib.sha256(img['resident']).hexdigest() == want_ab['images']['resident_sha256'] and
            hashlib.sha256(img['entry']).hexdigest() == want_ab['images']['entry_sha256'],
            'resident or ap-entry image differs from ../cpu-ap-board/receipt.json')
    want_af = json.loads(sb.AF_RECEIPT.read_text())
    fstage, _, fobjects, _, fnm = af.link_field(work, ap_inputs, wrappers, af.texts(), 'field')
    require(sha(fstage / 'firmware.bin') == want_af['link']['raw_sha256'] and
            hashlib.sha256(fnm.encode()).hexdigest() == want_af['link']['map_sha256'] and
            all(want_af['link'][k] == v for k, v in fobjects.items()),
            'the field link does not reproduce ../cpu-ap-field/receipt.json')         # 2: December 13 12:18
    fpub, fearly = work / 'ap-publisher-firmware.o', work / 'ap-early-firmware.o'
    require(sha(fpub) == want_ab['link']['object_sha256'] and sha(fearly) == want_ab['link']['early_object_sha256'],
            'the 12:18 publisher objects are not those of ../cpu-ap-board/receipt.json')

    want_pb = json.loads(PB_RECEIPT.read_text())                                      # 3: the smcpub probe
    qstaged, (qobj, _), qinputs, _ = ab.link(work, control_inputs, wrappers, img, {'ap-board.c': pb.pub_board()},
                                             'smcpub')
    qstage, _, qobjects, _, qnm = af.link_field(work, qinputs, wrappers, pb.pub_texts(), 'smcpub')
    require(sha(qstage / 'firmware.bin') == want_pb['link']['raw_sha256'] and
            hashlib.sha256(qnm.encode()).hexdigest() == want_pb['link']['map_sha256'] and
            all(want_pb['link'][k] == v for k, v in qobjects.items()) and
            sha(qobj) == want_pb['ap_link']['publisher_object_sha256'] and qstaged == want_pb['ap_link']['staged'],
            'the smcpub probe link does not reproduce ../cpu-ap-smcpub/receipt.json')

    assembled = tramp_assembled(work)
    board, retain, texts = iram_board(), iram_retain(), iram_texts()                  # 4: this image
    nstaged, (nobj, nearly), ninputs, _ = ab.link(work, control_inputs, wrappers, img,
                                                  {'ap-board.c': board, 'ap-retain.c': retain}, 'iram1')
    stage, inputs, objects, sym, nm = af.link_field(work, ninputs, wrappers, texts, 'iram1')
    require(objects['facts_object_sha256'] == af.dec12_reader(), 'facts.o differs from the December 12 reader')
    diff = minimal_diff(fpub, fearly, fstage, nobj, nearly, stage)
    field_funcs = ab.objdump_functions(fstage / 'firmware.elf')
    (linked, observed, record, tramp), one = linked_layer(work, stage, sym, img, control_callers, field_funcs)
    p = ir.fr.Linked((stage / 'firmware.bin').read_bytes(), nm)
    publisher = ir.publisher_replay(ab.replay, ab.replay_linked(stage, nm, dt, img, one), p, want_ab['replay'])
    rows = [s['row'] for s in publisher['scenarios']]
    powered = sum(any(st['pmc_writes'] for st in s['installs']) for s in publisher['scenarios'])
    require((len(rows), rows.count(ir.R_PASS), powered) == (19, 4, 9), f'scenario counts in README: {rows}')
    replayed = ir.replay_all(p)
    names = ('_start', 'diagnostic_media', 'diagnostic_media_end', '_end', '__wrap_main_loop', 'mocha_show_ap_facts',
             'mocha_board_facts', 'winprobe_install_acpi', 'winprobe_remove_acpi', 'mach_cpu_init', 'mab_smc', RECORD,
             TRAMP_SYMBOL, 'do_bootefi_exec', 'puts', 'printf', 'video_sync_all')
    result = dict(
        schema='mocha-ap-iram1-link/1',
        status='Host link and replay only. No boot image was packed by this script; nothing ran on a device.',
        sources={str(x.relative_to(ROOT)): sha(x) for x in (HERE / 'build.py', HERE / 'replay.py', OBSERVER)},
        pinned_inputs={str(x.relative_to(ROOT)): d for x, d in
                       sorted({**PINS, **SCRIPTS, **ir.PINNED}.items(), key=lambda x: str(x[0]))},
        reproduced=dict(
            cpu_ap_board=dict(receipt=str(af.AB_RECEIPT.relative_to(ROOT)), raw_sha256=want_ab['link']['raw_sha256'],
                              resident_sha256=want_ab['images']['resident_sha256'],
                              entry_sha256=want_ab['images']['entry_sha256']),
            cpu_ap_field=dict(receipt=str(sb.AF_RECEIPT.relative_to(ROOT)), raw_sha256=want_af['link']['raw_sha256'],
                              note='the link inside the image that ran on the board at 12:18 on 2026-12-13'),
            cpu_ap_smcpub=dict(receipt=str(PB_RECEIPT.relative_to(ROOT)), raw_sha256=want_pb['link']['raw_sha256'],
                               note='the link inside the packed probe image, not yet run on the board')),
        edits=dict(ap_board_c=dict(source=str(ab.BOARD_C.relative_to(ROOT)), replaced='mab_smc() and its comment',
                                   old_sha256=hashlib.sha256(sb.OLD_SMC.encode()).hexdigest(),
                                   new_sha256=hashlib.sha256(IRAM_SMC.encode()).hexdigest(),
                                   staged_sha256=hashlib.sha256(board.encode()).hexdigest()),
                   ap_retain_c=dict(source=str(RETAIN.relative_to(ROOT)), replaced='one line of mar_cores()',
                                    old=OLD_CORES.strip(), new=NEW_CORES.strip().splitlines()[-1].strip(),
                                    staged_sha256=hashlib.sha256(retain.encode()).hexdigest()),
                   observe_h=dict(source=str(OBSERVER.relative_to(ROOT)), sha256=sha(OBSERVER),
                                  replaces=str(af.OBSERVER.relative_to(ROOT)))),
        call=dict(fn='0x82000001', arg1='0x40000000 (IRAM)', arg2='0x0', r3_to_r7='0', calls=1,
                  iram=dict(address='0x40000000', bytes=4 * ir.IRAM_WORDS,
                            content='trampoline (14 instructions), mark TRM1, entry literal = CPU0 parking page + '
                                    '0x800, zeros; slots at 0x80 + 16 * Aff0', kept='until power-off'),
                  public_caller='github.com/Pisces-Moze/mocha-moze-linux c6b38f692b6c7ebf23b6ee66a7feef8627e82fde '
                                'arch/arm/mach-tegra/reset.c (blob 9e7988bf479beb12311d8e7de3557823bfcf6208)',
                  mab_smc_returns='1 if the readback differs (no call) or IRAM changed during the call, else r0',
                  cores_configured=['CPU1']),
        trampoline=dict(assembled=assembled, linked=tramp, unit=ir.tramp_unit()),
        ap_link=dict(inputs=len(ninputs), staged=nstaged, publisher_object_sha256=sha(nobj),
                     early_object_sha256=sha(nearly)),
        link=dict(inputs=len(inputs), raw_sha256=sha(stage / 'firmware.bin'),
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest(), **objects),
        object_comparison=diff,
        symbols={k: hex(sym[k]) for k in names},
        ap_linked_checks=linked, observer_checks=observed, record_checks=record,
        publisher_replay=publisher, observer_replay=replayed,
        judge_selftest=dict(judge=ir.judge_cases(), record_transcription_errors_rejected=ir.transcription_checks()),
        limits=LIMITS)
    if mutate:
        files = dict(texts, **{'ap-board.c': board, 'ap-retain.c': retain})
        result['mutations'] = mutations(work, control_inputs, wrappers, img, dt, control_callers, files, ninputs,
                                        want_ab, field_funcs)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--no-mutations', action='store_true')
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-ap-iram1-', dir='/var/tmp') as tmp, \
            contextlib.redirect_stdout(sys.stderr):           # the firmware helpers print progress
        result = build(Path(tmp), mutate=not args.no_mutations)
    text = json.dumps(result, indent=2) + '\n'
    if args.verify:
        require(not args.no_mutations, '--verify runs the mutations')
        require(RECEIPT.is_file() and RECEIPT.read_text() == text, 'receipt.json differs')
        print('OK: %d+%d publisher scenarios, %d observer runs, %d mutations rejected; raw %s' % (
            result['publisher_replay']['base_scenarios'], result['publisher_replay']['extra_scenarios'],
            len(result['observer_replay']['cases']), len(result['mutations']), result['link']['raw_sha256'][:16]))
    elif args.write:
        require(not args.no_mutations and not RECEIPT.exists(), 'receipt.json exists or mutations skipped')
        RECEIPT.open('x').write(text)
        print('wrote', RECEIPT)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
