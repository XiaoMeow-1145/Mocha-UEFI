#!/usr/bin/python3 -B
"""Offline link of the CPU1-3 witness-gate field image (PLAN.md §3). Never packs; pack.py does.

Two links in one scratch directory:
  1. ../cpu-ap-board/build.py link() (imported, pinned): the identity control
     link of ../cpu-mp-field with the CPU0-only publisher replaced by
     ap-publisher.o and ap-early.o added. It must reproduce
     ../cpu-ap-board/receipt.json: raw image, symbol map, both objects.
  2. The field link: link 1 with one launcher object replaced and one object
     added. In the staged launcher the Windows dispatch
     `status = do_bootefi_exec(image, NULL);` becomes mocha_show_ap_facts()
     (observe.h), which prints the 27 read-only values and stops in a WFI
     loop; the line before it says that the loader is not started instead of
     "Starting signed Windows diagnostics". ../cpu-board-facts/facts.c, the
     December 12 reader, is added after the launcher; its object must be
     byte-identical to the one in the December 12 image.
Checks on the field link:
  - ../cpu-ap-board linked_checks(): one SMC (mab_smc); the only added MCR is
    the ACTLR write in mach_cpu_init; D-cache path and SCTLR writers as in the
    control; glue called only from the publisher; AP images embedded exactly;
  - ../cpu-ap-board's Unicorn replay of the publisher (CPU1-3 running the real
    entry and resident code) on the field link; it must equal the replay in
    ../cpu-ap-board/receipt.json;
  - observer checks: the launcher path ends in mocha_show_ap_facts(), which
    has one WFI loop and no return; the launcher no longer calls
    do_bootefi_exec; the reader makes no call and has no privileged, barrier
    or multiple-store instruction; block write/erase stubs return 0;
  - replay.py: the observer replay (four fixtures, three reader patches), and
    its photo judge on the screen of every publisher scenario;
  - mutations of observe.h, facts.c and the staged launcher, each relinked,
    must be rejected by the observer replay or the linked checks.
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
    TRIAD / 'cpu-ap-board/build.py': '1060a2d60d164d684f3795ed5792bf2a52c1229dd3d45f026b86c00685361205',
    TRIAD / 'cpu-ap-board/replay.py': '0144bdfde8f417c623d2a2717537856c293158950b843577442a001328ee3509',
}
for _path, _digest in SCRIPTS.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned script changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


ab = load('mocha_ap_board_build', TRIAD / 'cpu-ap-board/build.py')
rp = load('mocha_ap_field_replay', HERE / 'replay.py')
mp, fw = ab.mp, ab.fw
require, sha, run, pfx = ab.require, ab.sha, ab.run, ab.pfx

RECEIPT = HERE / 'receipt.json'
OBSERVER, FACTS = HERE / 'observe.h', TRIAD / 'cpu-board-facts/facts.c'
AB_RECEIPT = TRIAD / 'cpu-ap-board/receipt.json'
DEC12 = mp.R7 / 'ram-passive-board-facts-1/verification.json'   # the December 12 image's build receipt
PINS = {
    **ab.PINS,
    AB_RECEIPT: '8f1c5047f082575979acbe720a7d296c36ce40a7ecb48214760701bf6b519201',
    FACTS: '410893e6f06493af33f51cd37feff6b40064103cb92743bfad47ed1e62905d29',
    DEC12: '82ae5dc4b142516108bc9c91c91d8c5aa7b24b2a568a4f43e240f9edfb96b85b',
    mp.LAUNCH: '9b49c2902e2f5924508bce025ada892cb5f82fcddfe124843e0e2fa5dc64ced5',
}
FACTS_FLAGS = ('-march=armv7-a', '-marm', '-mabi=aapcs', '-mfloat-abi=soft', '-ffixed-r9', '-fno-pie',
               '-fno-pic', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-jump-tables',
               '-ffreestanding', '-Werror')                    # as ../cpu-board-facts/build.py
READER_BANNED = {'mcr', 'mcrr', 'smc', 'hvc', 'svc', 'msr', 'cpsid', 'cpsie', 'wfi', 'wfe', 'sev', 'dsb', 'dmb',
                 'isb', 'stm', 'push', 'strb', 'strh', 'strd', 'blx', 'bl'}
OBSERVER_BANNED = {'mcr', 'mcrr', 'mrc', 'mrrc', 'smc', 'hvc', 'svc', 'msr', 'mrs', 'cpsid', 'cpsie', 'wfe', 'sev',
                   'blx', 'bx'}                               # its one WFI is checked separately
OBSERVER_CALLS = ('puts', 'printf', 'video_sync_all', 'mocha_board_facts')
HEADER = '#include <mmc.h>\n#endif'
NOTICE = '\tprintf("Starting signed Windows diagnostics from %s (%lu bytes RAM)\\n", actual, bytes);\n'
DISPATCH = '\tvideo_sync_all();\n\tstatus = do_bootefi_exec(image, NULL);\n'
STOP = ('\tprintf("Windows loader verified at %s (%lu bytes RAM); not starting it\\n", actual, bytes);\n'
        '\tvideo_sync_all();\n\tmocha_show_ap_facts();\n')
MARKERS = (b'reading 21 registers and 6 CPU values\n\0', b'begin schema=board-facts/1\n\0',
           b'end result=read sum=%08x\n\0',
           b'Mocha R7 | AP gate test done | Windows will not start | hold power to turn off\n\0',
           b'Windows loader verified at %s (%lu bytes RAM); not starting it\n\0')


def staged_launcher():
    pristine = mp.regular(mp.LAUNCH).read_text()
    require(pristine.count(HEADER) == pristine.count(NOTICE + DISPATCH) == pristine.count('do_bootefi_exec') == 1,
            'launcher insertion points changed')
    return (pristine.replace(HEADER, '#include <mmc.h>\n#include "observe.h"\n#endif')
            .replace(NOTICE + DISPATCH, STOP))


def texts():
    return {'sd_diagnostic.c': staged_launcher(), 'observe.h': mp.regular(OBSERVER).read_text(),
            'facts.c': mp.regular(FACTS).read_text()}


def link_ap(work, control_inputs, wrappers, img):
    """../cpu-ap-board's link, which must reproduce its receipt exactly."""
    want = json.loads(AB_RECEIPT.read_text())
    staged, (obj, early), inputs, _ = ab.link(work, control_inputs, wrappers, img)
    nm = run([pfx + 'nm', '-n', '--defined-only', work / 'firmware.elf'])
    link = want['link']
    require(sha(work / 'firmware.bin') == link['raw_sha256'] and
            hashlib.sha256(nm.encode()).hexdigest() == link['map_sha256'] and sha(obj) == link['object_sha256'] and
            sha(early) == link['early_object_sha256'] and len(inputs) == link['inputs'] and staged == want['staged'],
            'the AP link does not reproduce ../cpu-ap-board/receipt.json')
    return inputs, want


def link_field(work, ap_inputs, wrappers, staged_texts, tag):
    """The AP link with the launcher object replaced and facts.o added; linked in work/tag."""
    stage = work / tag
    stage.mkdir()
    for name, text in staged_texts.items():
        (stage / name).write_text(text)
    link = list(ap_inputs)
    obj, facts = stage / 'diagnostic-ap-field.o', stage / 'facts.o'
    fw.compile_object(mp.RECIPE, stage / 'sd_diagnostic.c', obj, ('-DMOCHA_SD_BOARD_PE', '-Werror'))
    fw.replace(link, work / 'diagnostic.o', obj)
    fw.compile_object(mp.RECIPE, stage / 'facts.c', facts, FACTS_FLAGS)
    require(not run([pfx + 'nm', '-u', facts]).strip(), 'facts.o depends on an external routine')
    require(run([pfx + 'nm', '--defined-only', '-g', facts]).split()[2::3] == ['mocha_board_facts'],
            'facts.o must export mocha_board_facts only')
    require('R_ARM_' not in run([pfx + 'objdump', '-r', facts]), 'facts.o has relocations')
    at = link.index(str(obj))
    link.insert(at + 1, str(facts))
    require(link[:at] == ap_inputs[:at] and link[at + 2:] == ap_inputs[at + 1:] and
            ap_inputs[at] == str(work / 'diagnostic.o') and len(link) == len(ap_inputs) + 1,
            'more than one replaced launcher and one added reader object')
    sym = fw.link(stage, link, 'firmware', wrappers)
    nm = run([pfx + 'nm', '-n', '--defined-only', stage / 'firmware.elf'])
    return stage, link, dict(staged_launcher_sha256=sha(stage / 'sd_diagnostic.c'),
                             launcher_object_sha256=sha(obj), facts_object_sha256=sha(facts)), sym, nm


def observer_checks(stage, sym, control_callers):
    """The launcher ends in the observer, the observer stops, the reader only reads."""
    funcs = ab.objdump_functions(stage / 'firmware.elf')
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

    ins = funcs['mocha_show_ap_facts']
    code = [i for i in ins if i[2] != '.word']
    calls = [t for _, op, t in branches('mocha_show_ap_facts') if op == 'bl']
    require(len(calls) == len(branches('mocha_show_ap_facts')) and set(calls) == set(OBSERVER_CALLS) and
            calls[:4] == ['puts', 'puts', 'video_sync_all', 'mocha_board_facts'] and calls[-1] == 'video_sync_all' and
            set(calls[4:-1]) == {'puts', 'printf'}, f'observer calls {calls}')
    ops = {i[2] for i in code}
    writes_pc = [i for i in code if re.match(r'pc\b', i[3]) or
                 (i[2].startswith(('ldm', 'pop')) and re.search(r'\bpc\b', i[3]))]
    require(not OBSERVER_BANNED & ops and not writes_pc, f'observer uses {sorted(OBSERVER_BANNED & ops)} or writes pc')
    wfi = [i for i in code if i[2] == 'wfi']
    end = code[-1]
    require(len(wfi) == 1 and code[-2] is wfi[0] and end[2] == 'b' and int(end[3].split()[0], 16) == wfi[0][0],
            'the observer does not end in its single WFI loop')

    reader = funcs['mocha_board_facts']
    rops = sorted({i[2] for i in reader if i[2] != '.word'})
    require(rops and not READER_BANNED & set(rops) and not ab.direct_targets(reader, 'mocha_board_facts'),
            f'reader uses {sorted(READER_BANNED & set(rops))} or branches out')
    return dict(launcher_chain=chain, do_bootefi_exec_callers=callers,
                do_bootefi_exec_callers_in_control=control_callers, observer_calls=calls,
                observer_halt=dict(wfi=hex(wfi[0][0]), branch=hex(end[0])), observer_opcodes=sorted(ops),
                reader_opcodes=rops, physical_block_write_erase_return_zero=True)


def judge_publisher(cases):
    """The photo judge on each publisher scenario's first screen: PASS exactly when all three cores pass."""
    out = []
    screen = rp.screen(rp.FIXTURES['distinct'])
    for case in cases:
        install = next(s for s in case['steps'] if s['step'] == 'install')
        got = rp.judge(install['log'] + screen)
        want = install['launch'] == ['POWERED'] * 3 and install['gate'] == ['OK'] * 3
        require((got['verdict'] == 'PASS') == want, f"judge disagrees with the replay: {case['scenario']}")
        out.append(dict(scenario=case['scenario'], verdict=got['verdict'],
                        failing=sorted(k for k, ok in got['criteria'].items() if not ok)))
    return out


def field_checks(work, stage, sym, nm, img, dt, control_callers):
    """All checks of one field link; raises ValueError (linked) or replay failures."""
    linked, one = ab.linked_checks(stage, img, work / 'control.elf')
    observed = observer_checks(stage, sym, control_callers)
    return linked, one, observed


MUTATIONS = [
    ('observer returns instead of stopping', 'observe.h',
     [('static noinline __noreturn void', 'static noinline void'),
      ('\tvideo_sync_all();\n\tfor (;;)\n\t\tasm volatile("wfi");\n}', '\tvideo_sync_all();\n}')]),
    ('Windows started before the observer', 'sd_diagnostic.c',
     [('\tmocha_show_ap_facts();\n', '\tstatus = do_bootefi_exec(image, NULL);\n\tmocha_show_ap_facts();\n')]),
    ('reading line flushed after the reads', 'observe.h',
     [('\tvideo_sync_all();\n\tmocha_board_facts(f);', '\tmocha_board_facts(f);\n\tvideo_sync_all();')]),
    ('observer writes PMC PWRGATE_TOGGLE', 'observe.h',
     [('\tmocha_board_facts(f);\n', '\t*(volatile u32 *)0x7000e430 = 0x109;\n\tmocha_board_facts(f);\n')]),
    ('observer issues an SMC', 'observe.h',
     [('\tmocha_board_facts(f);\n', '\tasm volatile(".arch_extension sec\\n\\tsmc\\t#0");\n\tmocha_board_facts(f);\n')]),
    ('stop with interrupts unmasked', 'observe.h',
     [('\tfor (;;)\n\t\tasm volatile("wfi");', '\tasm volatile("cpsie i");\n\tfor (;;)\n\t\tasm volatile("wfi");')]),
    ('no display flush before the stop', 'observe.h',
     [('turn off\\n");\n\tvideo_sync_all();\n', 'turn off\\n");\n')]),
    ('tail says Windows continues', 'observe.h',
     [('Windows will not start | hold power to turn off', 'Windows continues')]),
    ('CPU values printed out of order', 'observe.h', [('f[0], f[1], f[2]);', 'f[1], f[0], f[2]);')]),
    ('checksum skips the last value', 'observe.h',
     [('i < MOCHA_BOARD_FACTS; ++i)\n\t\tsum', 'i < MOCHA_BOARD_FACTS - 1; ++i)\n\t\tsum')]),
    ('reader acknowledges an interrupt (GICC_IAR)', 'facts.c', [('mbf_read(0x50042018)', 'mbf_read(0x5004200c)')]),
    ('reader reads CNTFRQ instead of NSACR', 'facts.c',
     [('out[5] = MBF_MRC(0, c1, c1, 2);', 'out[5] = MBF_MRC(0, c14, c0, 0);')]),
    ('reader stores past out[]', 'facts.c',
     [('\tout[26] = mbf_read(0x500420fc);',          # pointer laundered so the compiler sees no bound
       '\t{ mbf_u32 *p = out; __asm__("" : "+r"(p)); p[27] = mbf_read(0x500420fc); }')]),
]


def mutations(work, ap_inputs, wrappers, img, dt, control_callers, base):
    """Each mutation relinked; the observer replay or the linked checks must reject it. Both are recorded."""
    out = []
    for i, (label, name, edits) in enumerate(MUTATIONS):
        changed = dict(base)
        for old, new in edits:
            require(changed[name].count(old) == 1, f'mutation anchor missing: {label}')
            changed[name] = changed[name].replace(old, new)
        stage, _, objects, sym, nm = link_field(work, ap_inputs, wrappers, changed, f'mut{i}')
        verdict = dict(mutation=label, file=name)
        layers = (('observer_replay', lambda: rp.replay_all(rp.Linked((stage / 'firmware.bin').read_bytes(), nm))),
                  ('linked_checks', lambda: field_checks(work, stage, sym, nm, img, dt, control_callers)))
        for layer, check in layers:
            try:
                check()
                verdict[layer] = None
            except (ValueError, ab.replay.Failure) as exc:
                verdict[layer] = str(exc)[:300]
        verdict['reader_object_as_december_12'] = objects['facts_object_sha256'] == dec12_reader()
        if verdict['observer_replay'] is None and verdict['linked_checks'] is None:
            raise SystemExit(f'FAIL: mutation survived: {label}')
        out.append(verdict)
        shutil.rmtree(stage)
    return out


def dec12_reader():
    return json.loads(DEC12.read_text())['objects']['facts_object']


LIMITS = [
    'Host link, symbol and Unicorn checks only. No boot image was packed by this script (pack.py packs); '
    'nothing ran on a device.',
    'The publisher replay has the limits of ../cpu-ap-board (its receipt lists them): EFI services, '
    'console, clock, cache maintenance and the HIDREV, MC, PMC and GICD registers are models; CPU1-3 run '
    'the real entry and resident code with a fixed monitor exit state.',
    'Observer replay values are synthetic, not predictions. On December 12 the 27 values were read before '
    'any core was started; whether every one of them reads back the same way after CPU1-3 were powered '
    'is not known (the replay cannot show it).',
    'The stop is a WFI loop on CPU0 with the interrupt masks U-Boot left; the replay stops at the WFI. '
    'That the screen keeps its contents while CPU0 waits follows from the December 12 and 13 photos taken '
    'during a 30 s delay [inference]. CPU1-3 stay in the resident wait loop until power is removed.',
    'The Windows loader is still read from the RAM ESP and verified (efi_load_image) before the observer, '
    'as in a normal boot; it is never started.',
]


def build(work, mutate=True):
    for path, digest in PINS.items():
        require(sha(mp.regular(path)) == digest, f'pinned input changed: {path}')
    img = ab.images(work)
    control_inputs, wrappers, dt, _ = mp.prepare_control(work)
    control_callers = ab.callers_of(ab.objdump_functions(work / 'control.elf'), 'do_bootefi_exec')
    ap_inputs, want = link_ap(work, control_inputs, wrappers, img)
    base = texts()
    stage, inputs, objects, sym, nm = link_field(work, ap_inputs, wrappers, base, 'field')
    require(objects['facts_object_sha256'] == dec12_reader(), 'facts.o differs from the December 12 reader object')
    linked, one, observed = field_checks(work, stage, sym, nm, img, dt, control_callers)
    cases = json.loads(json.dumps(ab.replay_linked(stage, nm, dt, img, one).run_all()))   # as the receipt has it
    require(cases == want['replay'], 'the publisher replay on the field link differs from ../cpu-ap-board')
    judged = judge_publisher(cases)
    replayed = rp.replay_all(rp.Linked((stage / 'firmware.bin').read_bytes(), nm))
    names = ('_start', 'diagnostic_media', 'diagnostic_media_end', '_end', '__wrap_main_loop', 'mocha_show_ap_facts',
             'mocha_board_facts', 'winprobe_install_acpi', 'winprobe_remove_acpi', 'mach_cpu_init', 'mab_smc',
             'do_bootefi_exec', 'puts', 'printf', 'video_sync_all')
    result = dict(
        schema='mocha-ap-gate-field-link/1',
        status='Host link and replay only. No boot image was packed by this script; nothing ran on a device.',
        sources={str(p.relative_to(ROOT)): sha(p) for p in (HERE / 'build.py', HERE / 'replay.py', OBSERVER)},
        pinned_inputs={str(p.relative_to(ROOT)): d for p, d in
                       sorted({**PINS, **SCRIPTS, **rp.PINNED}.items(), key=lambda x: str(x[0]))},
        ap_link=dict(reproduces=str(AB_RECEIPT.relative_to(ROOT)), receipt_sha256=PINS[AB_RECEIPT],
                     raw_sha256=want['link']['raw_sha256'], map_sha256=want['link']['map_sha256'],
                     control_inputs=len(control_inputs), inputs=len(ap_inputs)),
        link=dict(ap_inputs=len(ap_inputs), inputs=len(inputs), replaced=['diagnostic.o'],
                  added=['facts.o, right after the launcher'], facts_flags=list(FACTS_FLAGS),
                  reader_object_as_december_12=dict(receipt=str(DEC12.relative_to(ROOT)),
                                                    facts_object_sha256=dec12_reader()),
                  raw_sha256=sha(stage / 'firmware.bin'), map_sha256=hashlib.sha256(nm.encode()).hexdigest(),
                  **objects),
        symbols={k: hex(sym[k]) for k in names},
        ap_linked_checks=linked, observer_checks=observed,
        publisher_replay=dict(scenarios=len(cases), equal_to_cpu_ap_board_receipt=True,
                              sha256=hashlib.sha256(json.dumps(cases, sort_keys=True).encode()).hexdigest()),
        judged_publisher_screens=judged, observer_replay=replayed, judge_selftest=rp.selftest(),
        limits=LIMITS)
    if mutate:
        result['mutations'] = mutations(work, ap_inputs, wrappers, img, dt, control_callers, base)
    return result


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--no-mutations', action='store_true')
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-ap-field-', dir='/var/tmp') as tmp, \
            contextlib.redirect_stdout(sys.stderr):           # the firmware helpers print progress
        result = build(Path(tmp), mutate=not args.no_mutations)
    text = json.dumps(result, indent=2) + '\n'
    if args.verify:
        require(not args.no_mutations, '--verify runs the mutations')
        require(RECEIPT.is_file() and RECEIPT.read_text() == text, 'receipt.json differs')
        print('OK: %d publisher scenarios, %d observer fixtures, %d mutations rejected; raw %s' % (
            result['publisher_replay']['scenarios'], len(result['observer_replay']['cases']),
            len(result['mutations']), result['link']['raw_sha256'][:16]))
    elif args.write:
        require(not args.no_mutations and not RECEIPT.exists(), 'receipt.json exists or mutations skipped')
        RECEIPT.open('x').write(text)
        print('wrote', RECEIPT)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
