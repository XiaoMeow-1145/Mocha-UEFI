#!/usr/bin/python3 -B
"""Offline link of the SMC public-caller probe (PLAN.md). Never packs; nothing here runs on a device.

The probe is the 2026-12-13 14:33 SMC argument probe (../cpu-ap-smcarg) with
mab_smc() and the observer changed, applied here as exact text edits to
staged copies; no file of another module is changed:
  - ap-board.c, mab_smc() only (replacing the original function, as
    ../cpu-ap-smcret and ../cpu-ap-smcarg do): the launch call is issued twice
    through one SMC instruction in a loop that is not unrolled, both times as
    the public Linux 6.12 caller issues it (PLAN.md §0-§1): fn as given,
    r1 = 0x40000000, r2 as given, r3-r7 = 0. Before call A the 256 bytes of
    IRAM at 0x40000000 are saved; between the calls a 256-byte stub
    (wfe; b <wfe>; zeros) is written there and read back; after call B the
    saved bytes are written back and read back. Everything is recorded in
    mocha_ap_smc[24]. mab_smc() returns 1 whatever the calls return, so
    ../cpu-ap-launch's flow records SMC_REFUSED and powers no core;
  - observe.h (this directory): the IRAM words and the two calls, before the
    27 read-only values of December 12.

One scratch directory, in this order:
  1. ../cpu-ap-board's link, which must reproduce its receipt;
  2. ../cpu-ap-field's field link, which must reproduce its receipt: the
     image that ran on the board at 12:18 on December 13;
  3. ../cpu-ap-smcarg's probe link, which must reproduce its receipt: the
     image that ran on the board at 14:33 on December 13;
  4. this probe's AP link and field link.
Checks on the probe:
  - object comparison with link 3 at section level: in ap-publisher.o only
    .text.mab_smc changes and only the stub's .rodata section and symbol are
    added; in the launcher object only .text.mocha_show_ap_facts changes;
    ap-early.o and facts.o are byte-identical;
  - ../cpu-ap-board linked_checks(): one SMC in the firmware, in mab_smc;
  - record (../cpu-ap-smcarg record_checks, unchanged): one 96-byte .data
    object, initial bytes (00 x 4 + ff x 28) x 3, referenced only from mab_smc
    and the observer through literal words, no MOVW/MOVT in either;
  - observer: as ../cpu-ap-smcarg, with two IRAM lines and four call lines;
  - replay.py: the publisher replay of ../cpu-ap-board's ten scenarios with
    the probe expectation (the two designed calls with r3-r7 = 0, IRAM as
    designed and restored, then SMC_REFUSED, no PMC write, no SGI, no AP run)
    and seven scenarios of answers and IRAM fixtures; every record equal to
    the model and the photo judge's verdict and PLAN.md §4 row as the model
    implies; the observer replay with four value fixtures x five record
    fixtures and three reader patches;
  - mutations (the 13 of ../cpu-ap-field, 18 new), each relinked, must be
    rejected by the publisher replay, the observer replay or the linked checks.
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
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent

SCRIPTS = {
    TRIAD / 'cpu-ap-smcarg/build.py': 'bd912562a03800179faadcac1c822bdd06fd8d82977122513cf9bd4948e3999e',
}
for _path, _digest in SCRIPTS.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned script changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sa = load('mocha_ap_smcarg_build_for_smcpub', TRIAD / 'cpu-ap-smcarg/build.py')
pr = load('mocha_ap_smcpub_replay', HERE / 'replay.py')
sb, af, ab, mp, fw = sa.sb, sa.af, sa.ab, sa.mp, sa.fw
require, sha = sa.require, sa.sha

RECEIPT = HERE / 'receipt.json'
OBSERVER = HERE / 'observe.h'
SA_RECEIPT = TRIAD / 'cpu-ap-smcarg/receipt.json'
PINS = {
    **sa.PINS,
    SA_RECEIPT: 'e80c1b6aaae3dac41869f6573af253ae3014ab295149e89414274b16b5db1298',
    sa.OBSERVER: '74ec31dcc1559d39590585f1ba73cb23447d88ba956cd59073919157b466f7db',
    TRIAD / 'cpu-ap-smcarg/replay.py': '24fe7088ea527d8a3fff4e8b2fd02a9e1c57b6e712d60fc860b3a781a2c8e819',
}
RECORD, SIZE, STUB_SYMBOL = pr.RECORD, 4 * pr.WORDS, 'mab_iram_stub'

PUB_SMC = '''/*
 * SMC public-caller probe (../cpu-ap-smcpub/PLAN.md): the launch call is
 * issued twice as the public Linux 6.12 Mocha caller issues it
 * (arch/arm/mach-tegra/reset.c there): r1 = 0x40000000 (IRAM), r3-r7 = 0.
 * Call A with IRAM as found; call B after a 256-byte stub has been written
 * there. IRAM is saved first and written back afterwards. One SMC
 * instruction, in a loop that is not unrolled or peeled.
 * mocha_ap_smc[0..7]: steps done, IRAM checksum before, IRAM words 0 and 1
 * before, stub readback differences, restore readback differences, IRAM
 * checksum after, bytes written. mocha_ap_smc[8k+8..8k+15]: calls so far, fn,
 * arg1, arg2, CPSR before the call, then r0-r2 as the call returned them.
 * Initialised .data, copied by relocation like mocha_ap_early; only mab_smc()
 * writes it. mab_smc() returns 1 whatever the calls return, so the launch
 * flow records SMC_REFUSED and powers no core.
 */
#define MAB_PROBE_CALLS		2
#define MAB_PROBE_IRAM		0x40000000u
#define MAB_PROBE_WORDS		64
extern u32 mocha_ap_smc[8 * (MAB_PROBE_CALLS + 1)];
u32 mocha_ap_smc[8 * (MAB_PROBE_CALLS + 1)] = {
	0, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u,
	0, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u,
	0, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u, ~0u,
};

/* wfe; b <wfe>: a core that ever ran from IRAM while the stub is there would wait in it. */
static const u32 mab_iram_stub[2] = { 0xe320f002, 0xeafffffd };

/* The stock TLK monitor saves the caller's r0-r12 and lr and writes r0 back. */
MAB_FN u32 mab_smc(void *ctx, u32 fn, u32 arg1, u32 arg2)
{
	volatile u32 *iram = (volatile u32 *)MAB_PROBE_IRAM;
	u32 *io = mocha_ap_smc;
	u32 save[MAB_PROBE_WORDS], sum = 0, bad;
	u32 calls = mocha_ap_smc[8 * MAB_PROBE_CALLS];

	(void)ctx;
	(void)arg1;
	for (u32 i = 0; i < MAB_PROBE_WORDS; ++i) {
		save[i] = iram[i];
		sum = (sum << 1 | sum >> 31) ^ save[i];
	}
	io[1] = sum;
	io[2] = save[0];
	io[3] = save[1];
	io[0] = 1;
#pragma GCC unroll 1
	for (u32 k = 0; k < MAB_PROBE_CALLS; ++k) {
		u32 *rec, cpsr, out0, out1, out2;

		asm volatile("" : "+r"(k));	/* k opaque: the loop is not peeled, one SMC */
		rec = &mocha_ap_smc[8 * (k + 1)];
		if (k == 1) {
			for (u32 i = 0; i < MAB_PROBE_WORDS; ++i)
				iram[i] = i < 2 ? mab_iram_stub[i] : 0;
			asm volatile("dsb" : : : "memory");
			bad = 0;
			for (u32 i = 0; i < MAB_PROBE_WORDS; ++i)
				bad += iram[i] != (i < 2 ? mab_iram_stub[i] : 0);
			io[4] = bad;
			io[0] = 3;
		}
		asm volatile("dsb" : : : "memory");
		asm volatile("mrs %0, cpsr" : "=r"(cpsr));
		{
			register u32 r0 asm("r0") = fn;
			register u32 r1 asm("r1") = MAB_PROBE_IRAM;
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
		rec[0] = ++calls;
		rec[1] = fn;
		rec[2] = MAB_PROBE_IRAM;
		rec[3] = arg2;
		rec[4] = cpsr;
		rec[5] = out0;
		rec[6] = out1;
		rec[7] = out2;
		io[0] = 2 * k + 2;
	}
	for (u32 i = 0; i < MAB_PROBE_WORDS; ++i)
		iram[i] = save[i];
	asm volatile("dsb" : : : "memory");
	bad = 0;
	sum = 0;
	for (u32 i = 0; i < MAB_PROBE_WORDS; ++i) {
		u32 w = iram[i];

		bad += w != save[i];
		sum = (sum << 1 | sum >> 31) ^ w;
	}
	io[5] = bad;
	io[6] = sum;
	io[7] = 4 * MAB_PROBE_WORDS;
	io[0] = 5;
	return 1;	/* never 0: no core is powered (PLAN.md §2) */
}
'''
MARKERS = (b'Mocha R7 | SMC public-caller probe, then board facts (read only)\n\0',
           b'iram steps=%08x before=%08x w0=%08x w1=%08x\n\0',
           b'iram stub=%08x restore=%08x after=%08x bytes=%08x sum=%08x\n\0',
           b'smc calls=%08x fn=%08x a1=%08x a2=%08x cpsr=%08x\n\0',
           b'smc out r0=%08x r1=%08x r2=%08x sum=%08x\n\0',
           b'reading 21 registers and 6 CPU values\n\0', b'begin schema=board-facts/1\n\0',
           b'end result=read sum=%08x\n\0',
           b'Mocha R7 | pub probe done | Windows will not start | hold power to turn off\n\0',
           b'Windows loader verified at %s (%lu bytes RAM); not starting it\n\0')


def pub_board():
    text = mp.regular(ab.BOARD_C).read_text()
    require(text.count(sb.OLD_SMC) == 1, 'mab_smc() in ap-board.c changed')
    return text.replace(sb.OLD_SMC, PUB_SMC)


def pub_texts():
    """The field image's staged launcher and reader, with this directory's observer."""
    return dict(af.texts(), **{'observe.h': mp.regular(OBSERVER).read_text()})


def minimal_diff(ref_pub, ref_early, ref_stage, probe_pub, probe_early, probe_stage):
    """Against the 14:33 probe: only mab_smc, the stub's constant and the observer change."""
    pub = sb.object_diff(ref_pub, probe_pub)
    launcher = sb.object_diff(ref_stage / 'diagnostic-ap-field.o', probe_stage / 'diagnostic-ap-field.o')
    require(pub['changed_sections'] == ['.text.mab_smc'] and
            pub['added_sections'] == ['.rodata.' + STUB_SYMBOL] and not pub['removed_sections'] and
            pub['added_symbols'] == [STUB_SYMBOL] and not pub['removed_symbols'],
            f'ap-publisher.o differs beyond mab_smc and its stub: {pub}')
    require(launcher['changed_sections'] == ['.text.mocha_show_ap_facts'] and not launcher['added_sections'] and
            not launcher['removed_sections'] and not launcher['added_symbols'] and not launcher['removed_symbols'],
            f'the launcher object differs beyond the observer: {launcher}')
    same = dict(ap_early=sha(ref_early) == sha(probe_early),
                facts=sha(ref_stage / 'facts.o') == sha(probe_stage / 'facts.o'))
    require(all(same.values()), f'ap-early.o or facts.o differs: {same}')
    return dict(against='../cpu-ap-smcarg probe link (2026-12-13 14:33)', ap_publisher=pub, launcher=launcher,
                byte_identical=dict(ap_early_object=sha(probe_early), facts_object=sha(probe_stage / 'facts.o')))


def stub_checks(stage, funcs):
    """The stub constant: 8 bytes, read only, used only by mab_smc, holding wfe; b <wfe>."""
    elf, raw = stage / 'firmware.elf', (stage / 'firmware.bin').read_bytes()
    rows = sb.nm_rows(elf)
    at = {r[-1]: int(r[0], 16) for r in rows}
    hits = [r for r in rows if len(r) == 4 and r[3] == STUB_SYMBOL]
    require(len(hits) == 1 and hits[0][2] in ('r', 'R') and int(hits[0][1], 16) == 8, f'stub symbol {hits}')
    addr = int(hits[0][0], 16)
    words = list(int.from_bytes(raw[addr - at['_start'] + 4 * i:][:4], 'little') for i in range(2))
    require(words == pr.STUB[:2], f'stub words {[hex(w) for w in words]}')
    users = sorted({f for f, ins in funcs.items() for _, w, op, _ in ins if op == '.word' and addr <= w < addr + 8})
    require(users == ['mab_smc'], f'stub referenced from {users}')
    return dict(symbol=STUB_SYMBOL, address=hex(addr), bytes=8, words=['%08x' % w for w in words],
                literal_references=users)


def observer_checks(stage, sym, funcs, control_callers):
    """As ../cpu-ap-smcarg observer_checks(), with this observer's text and record lines."""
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
            set(calls[1:head - 2]) == {'printf'} and len(calls[1:head - 2]) in (4, pr.LINES) and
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


def linked_layer(work, stage, sym, img, control_callers, field_funcs):
    """../cpu-ap-board linked_checks, then the observer, record and stub checks; returns (results, one)."""
    linked, one = ab.linked_checks(stage, img, work / 'control.elf')
    funcs = ab.objdump_functions(stage / 'firmware.elf')
    return (linked, observer_checks(stage, sym, funcs, control_callers),
            sa.record_checks(stage, funcs, field_funcs), stub_checks(stage, funcs)), one


# ---- mutations -----------------------------------------------------------------------------------
def new_mutations(observer):
    block = observer[observer.index('\tprintf("iram steps'):observer.index('\tputs("reading')]
    return [
        ('IRAM not written back', 'ap-board.c', [('\t\tiram[i] = save[i];\n', '\t\t(void)save[i];\n')]),
        ('IRAM written back with a wrong value', 'ap-board.c', [('iram[i] = save[i];', 'iram[i] = save[i] ^ 1;')]),
        ('stub written before call A', 'ap-board.c', [('\t\tif (k == 1) {', '\t\tif (k == 0) {')]),
        ('stub one word longer than 256 bytes', 'ap-board.c',
         [('i < MAB_PROBE_WORDS; ++i)\n\t\t\t\tiram[i] = i < 2', 'i <= MAB_PROBE_WORDS; ++i)\n\t\t\t\tiram[i] = i < 2')]),
        ('stub readback not counted', 'ap-board.c',
         [('bad += iram[i] != (i < 2 ? mab_iram_stub[i] : 0);', 'bad += 0 * iram[i];')]),
        ('r3 = 1 at the call', 'ap-board.c', [('register u32 r3 asm("r3") = 0;', 'register u32 r3 asm("r3") = 1;')]),
        ('r7 = arg1 at the call', 'ap-board.c',
         [('register u32 r7 asm("r7") = 0;', 'register u32 r7 asm("r7") = arg1;')]),
        ('call address is the parking page (arg1)', 'ap-board.c',
         [('register u32 r1 asm("r1") = MAB_PROBE_IRAM;', 'register u32 r1 asm("r1") = arg1;')]),
        ('call B with arg2 + 1', 'ap-board.c',
         [('register u32 r2 asm("r2") = arg2;', 'register u32 r2 asm("r2") = arg2 + k;')]),
        ("mab_smc returns call A's r0 (a launch can follow)", 'ap-board.c',
         [('\treturn 1;\t/* never 0', '\treturn mocha_ap_smc[13];\t/* never 0')]),
        ('loop peeled: two SMC instructions', 'ap-board.c',
         [('\t\tasm volatile("" : "+r"(k));\t/* k opaque: the loop is not peeled, one SMC */\n', '')]),
        ('steps stop at 4 (restore not marked)', 'ap-board.c', [('\tio[0] = 5;\n', '\tio[0] = 4;\n')]),
        ('IRAM sum before skips the last word', 'ap-board.c',
         [('sum = (sum << 1 | sum >> 31) ^ save[i];', 'sum = (sum << 1 | sum >> 31) ^ (i < 63 ? save[i] : 0);')]),
        ('observer shows call A only', 'observe.h',
         [('\tprintf("smc calls=%08x fn=%08x a1=%08x a2=%08x cpsr=%08x\\n", s[16], s[17], s[18], s[19], s[20]);\n'
           '\tprintf("smc out r0=%08x r1=%08x r2=%08x sum=%08x\\n", s[21], s[22], s[23], bsum);\n', '')]),
        ('IRAM sum over seven words', 'observe.h',
         [('j < 8; ++j)\n\t\tisum', 'j < 7; ++j)\n\t\tisum')]),
        ('a pair sum skips the last word', 'observe.h', [('j < 8; ++j) {\n\t\tasum', 'j < 7; ++j) {\n\t\tasum')]),
        ('records printed after the board facts are read', 'observe.h',
         [(block + '\tputs("reading', '\tputs("reading'),
          ('\tmocha_board_facts(f);\n', '\tmocha_board_facts(f);\n' + block)]),
        ('observer clears the record after reading it', 'observe.h',
         [('\tfor (int j = 0; j < MOCHA_AP_SMC; ++j)', '\tmocha_ap_smc[0] = 0;\n\tfor (int j = 0; j < MOCHA_AP_SMC; ++j)')]),
    ]


REJECTS = (ValueError, ab.replay.Failure, pr.uc.UcError)


def mutations(work, control_inputs, wrappers, img, dt, control_callers, files, probe_inputs, want_ab, field_funcs):
    """Each mutation relinked; the publisher replay, the observer replay or the linked checks must reject it."""
    out = []
    for i, (label, name, edits) in enumerate([*af.MUTATIONS, *new_mutations(files['observe.h'])]):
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
        except REJECTS as exc:
            verdict['linked_checks'] = str(exc)[:300]
            with contextlib.suppress(*REJECTS):
                _, one = ab.linked_checks(stage, img, work / 'control.elf')
        p = pr.fr.Linked((stage / 'firmware.bin').read_bytes(), nm)
        try:
            pr.replay_all(p)
            verdict['observer_replay'] = None
        except REJECTS as exc:
            verdict['observer_replay'] = str(exc)[:300]
        if obj is None:
            verdict['publisher_replay'] = 'not run: ap-publisher.o is the probe object'
        elif one is None:
            verdict['publisher_replay'] = 'not run: the glue symbols did not pass ../cpu-ap-board linked_checks'
        else:
            try:
                pr.publisher_replay(ab.replay, ab.replay_linked(stage, nm, dt, img, one), p, want_ab['replay'])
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
    'The caller conditions copied are those of the public Linux 6.12 Mocha port (PLAN.md §0-§1): fn, '
    'r1 = 0x40000000, r2 = 0, r3-r7 = 0, IRAM holding code at the call. Its IRAM code is Linux\'s reset handler; '
    'here it is an 8-byte stub followed by zeros. That the public caller gets 0 is an inference from its source '
    '(nonzero stops the kernel) and its published four-core result, not a reading.',
    'The monitor is a model in the publisher replay: it answers each call as the scenario says. The replay shows '
    'that the records and the screen carry whatever the calls returned and that no answer powers or signals a '
    'core; it cannot predict what the board returns.',
    'That no core is powered rests on mab_smc() returning 1 (source) and on the publisher replay, in which the '
    'model accepts at least one of the two calls in seven of the seventeen scenarios and both in five; a '
    'mutation that returns a call\'s r0 instead is rejected by it.',
    'A call the provider accepts changes the address it keeps until power-off; this image never powers a core, '
    'so the address is not used. Whether an accepted call has any other effect is not known and not modelled.',
    'IRAM is modelled as plain memory (or, in one scenario, memory that ignores writes). The 256 bytes at '
    '0x40000000 are written back and read back; what else may use IRAM at that moment is not modelled. U-Boot maps '
    'IRAM uncached (build/u-boot-src/arch/arm/lib/cache-cp15.c mmu_setup), so no cache maintenance is done.',
    'The record holds the registers as mab_smc() has them after each SMC instruction returned to it. If a call '
    'does not return, nothing after it runs and the screen stops before the observer (a stop condition); IRAM '
    'then keeps the stub until power-off.',
    'The publisher replay has the limits of ../cpu-ap-board (its receipt lists them); the observer replay '
    'values and records are synthetic, not predictions.',
    'References to the record are found through literal words; the two users have no MOVW/MOVT. The crt0 '
    'literal for winprobe_early_stack_top has the record\'s address and is accepted only because the same word '
    'sits at the same pc in the December 13 12:18 link (../cpu-ap-smcarg record_checks).',
    'Screen rows: the observer block has as many lines as on 14:33 (the photo of 14:33 had more than a third of '
    'the screen free below the last line).',
]


def build(work, mutate=True):
    for path, digest in PINS.items():
        require(sha(mp.regular(path)) == digest, f'pinned input changed: {path}')
    img = ab.images(work)
    control_inputs, wrappers, dt, _ = mp.prepare_control(work)
    control_callers = ab.callers_of(ab.objdump_functions(work / 'control.elf'), 'do_bootefi_exec')

    ap_inputs, want_ab = af.link_ap(work, control_inputs, wrappers, img)            # 1: ../cpu-ap-board
    want_af = json.loads(sb.AF_RECEIPT.read_text())
    fstage, _, fobjects, _, fnm = af.link_field(work, ap_inputs, wrappers, af.texts(), 'field')
    require(sha(fstage / 'firmware.bin') == want_af['link']['raw_sha256'] and
            hashlib.sha256(fnm.encode()).hexdigest() == want_af['link']['map_sha256'] and
            all(want_af['link'][k] == v for k, v in fobjects.items()),
            'the field link does not reproduce ../cpu-ap-field/receipt.json')         # 2: December 13 12:18

    want_sa = json.loads(SA_RECEIPT.read_text())                                      # 3: December 13 14:33
    rstaged, (robj, rearly), rinputs, _ = ab.link(work, control_inputs, wrappers, img,
                                                  {'ap-board.c': sa.arg_board()}, 'smcarg')
    rstage, _, robjects, _, rnm = af.link_field(work, rinputs, wrappers, sa.arg_texts(), 'smcarg')
    require(sha(rstage / 'firmware.bin') == want_sa['link']['raw_sha256'] and
            hashlib.sha256(rnm.encode()).hexdigest() == want_sa['link']['map_sha256'] and
            all(want_sa['link'][k] == v for k, v in robjects.items()) and
            sha(robj) == want_sa['ap_link']['publisher_object_sha256'] and rstaged == want_sa['ap_link']['staged'],
            'the 14:33 probe link does not reproduce ../cpu-ap-smcarg/receipt.json')

    board, texts = pub_board(), pub_texts()                                           # 4: this probe
    pstaged, (pobj, pearly), pinputs, _ = ab.link(work, control_inputs, wrappers, img, {'ap-board.c': board},
                                                  'probe')
    stage, inputs, objects, sym, nm = af.link_field(work, pinputs, wrappers, texts, 'probe')
    require(objects['facts_object_sha256'] == af.dec12_reader(), 'facts.o differs from the December 12 reader')
    diff = minimal_diff(robj, rearly, rstage, pobj, pearly, stage)
    field_funcs = ab.objdump_functions(fstage / 'firmware.elf')
    (linked, observed, record, stub), one = linked_layer(work, stage, sym, img, control_callers, field_funcs)
    p = pr.fr.Linked((stage / 'firmware.bin').read_bytes(), nm)
    publisher = pr.publisher_replay(ab.replay, ab.replay_linked(stage, nm, dt, img, one), p, want_ab['replay'])
    answered = [[int(c['r0'], 16) for c in r['calls']] for r in publisher['records'] if r['calls'] is not None
                and r['record'][0] == '%08x' % pr.STEPS]
    require((sum(0 in a for a in answered), sum(a == [0] * pr.CALLS for a in answered), len(publisher['records']))
            == (7, 5, 17), f'scenario counts in LIMITS: {answered}')
    replayed = pr.replay_all(p)
    rows = dict(smcarg_observer=len(sa.ar.screen(pr.FIXTURES['distinct'], sa.ar.RECORDS['as_on_1337'])),
                probe_observer=len(pr.screen(pr.FIXTURES['distinct'], pr.RECORDS['as_on_1433'])))
    require(rows['probe_observer'] == rows['smcarg_observer'], f'observer lines {rows}')
    names = ('_start', 'diagnostic_media', 'diagnostic_media_end', '_end', '__wrap_main_loop', 'mocha_show_ap_facts',
             'mocha_board_facts', 'winprobe_install_acpi', 'winprobe_remove_acpi', 'mach_cpu_init', 'mab_smc', RECORD,
             STUB_SYMBOL, 'do_bootefi_exec', 'puts', 'printf', 'video_sync_all')
    result = dict(
        schema='mocha-ap-smcpub-link/1',
        status='Host link and replay only. No boot image was packed by this script; nothing ran on a device.',
        sources={str(x.relative_to(ROOT)): sha(x) for x in (HERE / 'build.py', HERE / 'replay.py', OBSERVER)},
        pinned_inputs={str(x.relative_to(ROOT)): d for x, d in
                       sorted({**PINS, **SCRIPTS, **pr.PINNED}.items(), key=lambda x: str(x[0]))},
        reproduced=dict(
            cpu_ap_board=dict(receipt=str(af.AB_RECEIPT.relative_to(ROOT)), raw_sha256=want_ab['link']['raw_sha256']),
            cpu_ap_field=dict(receipt=str(sb.AF_RECEIPT.relative_to(ROOT)), raw_sha256=want_af['link']['raw_sha256'],
                              note='the link inside the image that ran on the board at 12:18 on 2026-12-13'),
            cpu_ap_smcarg=dict(receipt=str(SA_RECEIPT.relative_to(ROOT)), raw_sha256=want_sa['link']['raw_sha256'],
                               note='the link inside the image that ran on the board at 14:33 on 2026-12-13')),
        edits=dict(ap_board_c=dict(source=str(ab.BOARD_C.relative_to(ROOT)), replaced='mab_smc() and its comment',
                                   old_sha256=hashlib.sha256(sb.OLD_SMC.encode()).hexdigest(),
                                   new_sha256=hashlib.sha256(PUB_SMC.encode()).hexdigest(),
                                   staged_sha256=hashlib.sha256(board.encode()).hexdigest()),
                   observe_h=dict(source=str(OBSERVER.relative_to(ROOT)), sha256=sha(OBSERVER),
                                  replaces=str(af.OBSERVER.relative_to(ROOT)))),
        calls=dict(fn='0x82000001', arg1='0x40000000 (IRAM) both times', arg2='0x0', r3_to_r7='0',
                   iram=dict(address='0x40000000', bytes=4 * pr.IRAM_WORDS,
                             call_a='as found', call_b='stub: e320f002 (wfe), eafffffd (b <wfe>), zeros',
                             after='written back as found and read back'),
                   public_caller='github.com/Pisces-Moze/mocha-moze-linux c6b38f692b6c7ebf23b6ee66a7feef8627e82fde '
                                 'arch/arm/mach-tegra/reset.c (blob 9e7988bf479beb12311d8e7de3557823bfcf6208)',
                   mab_smc_returns=1, cores_powered=False),
        ap_link=dict(inputs=len(pinputs), staged=pstaged, publisher_object_sha256=sha(pobj),
                     early_object_sha256=sha(pearly)),
        link=dict(inputs=len(inputs), raw_sha256=sha(stage / 'firmware.bin'),
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest(), **objects),
        object_comparison=diff,
        symbols={k: hex(sym[k]) for k in names},
        ap_linked_checks=linked, observer_checks=observed, record_checks=record, stub_checks=stub,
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
    with tempfile.TemporaryDirectory(prefix='mocha-ap-smcpub-', dir='/var/tmp') as tmp, \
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
