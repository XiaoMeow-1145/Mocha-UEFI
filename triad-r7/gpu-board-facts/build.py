#!/usr/bin/python3 -B
"""Offline link of the read-only GPU facts observer. Never packs a boot image or media.

Starts from the identity control link that ../cpu-mp-field reproduces byte for
byte (the base of the December 7 and December 12 field images) and makes the
two changes ../cpu-board-facts made: the launcher is recompiled so that
observe.h runs right before do_bootefi_exec, and one reader object,
gpu-facts.o, is added right after it. Then:
  - object checks: gpu-facts.o has no imports and exports mocha_gpu_facts only;
  - link checks: only the launcher is replaced and gpu-facts.o added; every
    other input is the control's; no AP component or MP query;
  - linked checks: the Windows dispatch reaches the observer once, right
    before do_bootefi_exec; the observer calls only puts, printf,
    video_sync_all, udelay, mocha_gpu_facts, i2c_get_chip_for_busnum and
    dm_i2c_reg_read, with no indirect call; the reader calls nothing and has
    no MCR, SMC, barrier, store-multiple or similar; the physical block write
    and erase stubs still return 0; the CPU0-only table is embedded;
  - replay.py runs the linked observer and reader in Unicorn, then its
    decoder and transcription self-checks;
  - mutations of gpu-facts.c and observe.h, each relinked, must fail.
--write creates receipt.json once; --verify compares a fresh run with it.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent

SCRIPTS = {TRIAD / 'cpu-mp-field/build.py': '9d45b0e58b1ba4656a10392e789d6d8fd7e6144ab1734d2c38adacdf1edf13c3'}
for _path, _digest in SCRIPTS.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned script changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mp = load('mocha_cpu_mp_field_build', TRIAD / 'cpu-mp-field/build.py')
fw, owner, require, sha, run, pfx = mp.fw, mp.owner, mp.require, mp.sha, mp.run, mp.pfx
sys.path.insert(0, str(HERE))
import replay  # noqa: E402

RECEIPT = HERE / 'receipt.json'
FACTS, OBSERVER = HERE / 'gpu-facts.c', HERE / 'observe.h'
FACTS_FLAGS = ('-march=armv7-a', '-marm', '-mabi=aapcs', '-mfloat-abi=soft', '-ffixed-r9', '-fno-pie',
               '-fno-pic', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-jump-tables',
               '-ffreestanding', '-Werror')
OBSERVER_CALLS = ('puts', 'printf', 'video_sync_all', 'udelay', 'mocha_gpu_facts', 'i2c_get_chip_for_busnum',
                  'dm_i2c_reg_read')
BANNED = {'mcr', 'mcrr', 'smc', 'hvc', 'svc', 'msr', 'cpsid', 'cpsie', 'wfi', 'wfe', 'sev', 'dsb', 'dmb',
          'isb', 'stm', 'push', 'strb', 'strh', 'strd', 'blx', 'bl'}
MARKERS = (b'reading 6 registers\n\0', b'begin schema=gpu-facts/1\n\0', b'reading PMIC 0x58 on I2C bus 0\n\0',
           b'end result=read sum=%08x\n\0', b'Mocha R7 | read only | Windows continues in 30 seconds\n\0')


def insert_observer(work, inputs, texts, tag):
    stage = work / tag
    stage.mkdir()
    pristine = mp.LAUNCH.read_text()
    header = '#include <mmc.h>\n#endif'
    call = '\tvideo_sync_all();\n\tstatus = do_bootefi_exec(image, NULL);'
    require(pristine.count(header) == pristine.count(call) == 1, 'launcher insertion points changed')
    launcher = stage / 'sd_diagnostic.c'
    launcher.write_text(pristine.replace(header, '#include <mmc.h>\n#include "observe.h"\n#endif')
                        .replace(call, call.replace('\n\tstatus', '\n\tmocha_show_gpu_facts();\n\tstatus')))
    for name, text in texts.items():
        (stage / name).write_text(text)
    link = list(inputs)
    obj = stage / 'diagnostic-observer.o'
    fw.compile_object(mp.RECIPE, launcher, obj, ('-DMOCHA_SD_BOARD_PE', '-Werror'))
    fw.replace(link, work / 'diagnostic.o', obj)
    facts = stage / 'gpu-facts.o'
    fw.compile_object(mp.RECIPE, stage / 'gpu-facts.c', facts, FACTS_FLAGS)
    require(not run([pfx + 'nm', '-u', facts]).strip(), 'gpu-facts.o depends on an external routine')
    require(run([pfx + 'nm', '--defined-only', '-g', facts]).split()[2::3] == ['mocha_gpu_facts'],
            'gpu-facts.o must export mocha_gpu_facts only')
    at = link.index(str(obj))
    link.insert(at + 1, str(facts))
    require(link[:at] == inputs[:at] and link[at + 2:] == inputs[at + 1:] and
            inputs[at] == str(work / 'diagnostic.o') and len(link) == len(inputs) + 1,
            'more than one replaced launcher and one added reader object')
    require(not any(re.search(r'(ap_entry|parking_v1|resident|tegra124_late|query)[.]o$', x) for x in link),
            'AP component or MP query in the link')
    return link, dict(staged_launcher_sha256=sha(launcher), launcher_object_sha256=sha(obj),
                      facts_object_sha256=sha(facts))


def linked_checks(work, sym, name):
    elf = work / (name + '.elf')
    raw = (work / (name + '.bin')).read_bytes()
    start = sym['_start']

    def at(symbol, n):
        off = sym[symbol] - start
        require(0 <= off <= len(raw) - n, 'symbol outside the raw image: ' + symbol)
        return raw[off:off + n]

    def dis(fn):
        return run([pfx + 'objdump', '--disassemble=' + fn, elf])

    def branches(fn):
        """Branches that leave fn: (pc, mnemonic, target)."""
        return [(int(a, 16), op, target) for a, op, target in re.findall(
            r'^\s*([\da-f]+):\s+[\da-f]{8}\s+(b\w*)\s+[\da-f]+ <([^>+]+)>', dis(fn), re.M) if target != fn]

    def sequence(fn, expected):
        edges, out, idx = branches(fn), [], 0
        for target in expected:
            while idx < len(edges) and edges[idx][2] != target:
                idx += 1
            require(idx < len(edges), 'missing linked ' + fn + ' -> ' + target)
            out.append(dict(caller=fn, pc=hex(edges[idx][0]), callee=target, target=hex(sym[target])))
            idx += 1
        return out

    require(not any(re.search(r'mocha_(ap_|smc|mp_)|parking_v1|cpu_extra_aml|^resident_|^mocha_late', k)
                    for k in sym) and all('__wrap_' + x in sym for x in fw.WRAP) and not {
                'legacy_card_main_loop', 'start_windows', 'start_checked_sd', 'probe_write'} & sym.keys(),
            'unexpected AP, MP query or physical-media entry')
    for guard in ('__wrap_blk_dwrite', '__wrap_blk_derase'):
        require(at(guard, 8) == bytes.fromhex('0000a0e31eff2fe1'), 'physical block guard differs')
    aml = (mp.BASE / 'dsdt-1cpu.aml').read_bytes()[36:]
    require(at('cpu_aml', len(aml)) == aml and all(m in raw for m in MARKERS) and
            b'/EFI/BOOT/BOOTARM.EFI\0' in raw and b'blkmap %d:1\0' in raw,
            'CPU0 table, observer text or guarded boot path missing')
    chain = sequence('__wrap_main_loop', (*mp.SOURCE_CHAIN[:-1], 'video_sync_all', 'mocha_show_gpu_facts',
                                         mp.SOURCE_CHAIN[-1]))
    targets = [t for _, _, t in branches('__wrap_main_loop')]
    require(targets.count('mocha_show_gpu_facts') == targets.count('do_bootefi_exec') == 1, 'ambiguous dispatch')
    observer = dis('mocha_show_gpu_facts')
    callees = [t for _, _, t in branches('mocha_show_gpu_facts')]
    require(set(callees) == set(OBSERVER_CALLS), f'observer calls {sorted(set(callees))}')
    require(not re.search(r'\sblx\s+r\d|\sbx\s+r(?!14\b)\d|\smov\s+pc,|\sldr\s+pc,|\sldm\w*\s+[^\n]*pc',
                          observer.replace('bx\tlr', 'ret')), 'indirect branch in the observer')
    chain += sequence('mocha_show_gpu_facts', ('puts', 'video_sync_all', 'mocha_gpu_facts', 'puts', 'printf',
                                               'puts', 'video_sync_all', 'i2c_get_chip_for_busnum',
                                               'dm_i2c_reg_read', 'printf', 'puts', 'video_sync_all', 'udelay'))
    require(not branches('mocha_gpu_facts'), 'reader branches out')
    ops = re.findall(r'^\s*[\da-f]+:\s+[\da-f]{8}\s+(\w+)', dis('mocha_gpu_facts'), re.M)
    require(ops and not BANNED & set(ops), f'reader uses {sorted(BANNED & set(ops))}')
    return chain, callees, sorted(set(ops))


def link(work, inputs, wrappers, texts, tag):
    staged, objects = insert_observer(work, inputs, texts, 'stage-' + tag)
    sym = fw.link(work, staged, tag, wrappers)
    nm = run([pfx + 'nm', '-n', '--defined-only', work / (tag + '.elf')])
    return staged, objects, sym, nm


MUTATIONS = [
    ('reader loads the GK20A aperture', 'gpu-facts.c', 'mgf_read(0x6000667c)', 'mgf_read(0x57000000)'),
    ('reader sets the GPU rail clamp', 'gpu-facts.c',
     '\tout[0] = mgf_read(0x7000e6d4);\t\t/* PMC_GPU_RG_CNTRL_0: GPU rail clamp */',
     '\t*(volatile mgf_u32 *)0x7000e6d4 = 1;\n\tout[0] = mgf_read(0x7000e6d4);'),
    ('reader skips the MC hot reset status', 'gpu-facts.c',
     '\tout[5] = mgf_read(0x70019974);\t\t/* MC_CLIENT_HOTRESET_STAT_1: GPU = bit 2 */', '\tout[5] = 0;'),
    ('PMIC looked up on bus 1', 'observe.h', 'i2c_get_chip_for_busnum(0, 0x58, 1, &pmic)',
     'i2c_get_chip_for_busnum(1, 0x58, 1, &pmic)'),
    ('PMIC byte read through a read-modify-write', 'observe.h', 'v = dm_i2c_reg_read(pmic, regs[i]);',
     'v = dm_i2c_reg_clrset(pmic, regs[i], 0, 0);'),
    ('SMPS45 force register read instead of voltage', 'observe.h', '{ 0x44, 0x28, 0x2b, 0x2b, 0x28, 0x44 }',
     '{ 0x44, 0x28, 0x2a, 0x2a, 0x28, 0x44 }'),
    ('PMIC reads continue after a failure', 'observe.h', '\t\tif (v < 0)\n\t\t\tbreak;\n', ''),
    ('PMIC read although the lookup failed', 'observe.h',
     'for (i = 0; !f[MOCHA_GPU_MMIO] && i < MOCHA_GPU_PMIC; ++i)', 'for (i = 0; i < MOCHA_GPU_PMIC; ++i)'),
    ('reading line flushed after the loads', 'observe.h',
     '\tputs("reading 6 registers\\n");\n\tvideo_sync_all();\n\tmocha_gpu_facts(f);',
     '\tputs("reading 6 registers\\n");\n\tmocha_gpu_facts(f);\n\tvideo_sync_all();'),
    ('PMIC line not flushed before the I2C reads', 'observe.h',
     '\tputs("reading PMIC 0x58 on I2C bus 0\\n");\n\tvideo_sync_all();\n',
     '\tputs("reading PMIC 0x58 on I2C bus 0\\n");\n'),
    ('CAR values printed out of order', 'observe.h', 'f[1], f[2], f[3]);', 'f[2], f[1], f[3]);'),
    ('checksum skips the chip code', 'observe.h', '\tfor (i = 0; i < MOCHA_GPU_VALUES; ++i)\n\t\tsum',
     '\tfor (i = 0; i < MOCHA_GPU_VALUES; ++i)\n\t\tif (i != MOCHA_GPU_MMIO)\n\t\t\tsum'),
    ('delay shortened to 3 seconds', 'observe.h', 'mdelay(30000);', 'mdelay(3000);'),
]


def mutations(work, inputs, wrappers, texts):
    """Each mutation is relinked; the replay alone must reject it. The linked checks run too and are recorded."""
    out = []
    for i, (label, name, old, new) in enumerate(MUTATIONS):
        require(texts[name].count(old) == 1, f'mutation anchor missing: {label}')
        changed = dict(texts, **{name: texts[name].replace(old, new)})
        _, _, sym, nm = link(work, inputs, wrappers, changed, f'mut{i}')
        verdict = dict(mutation=label, file=name)
        for layer, check in (('replay', lambda: replay.replay_all(work / f'mut{i}.bin', nm)),
                             ('linked_checks', lambda: linked_checks(work, sym, f'mut{i}'))):
            try:
                check()
                verdict[layer] = None
            except ValueError as exc:
                verdict[layer] = str(exc)[:300]
        if verdict['replay'] is None:
            raise SystemExit(f'FAIL: mutation survived the replay: {label}')
        out.append(verdict)
    return out


LIMITS = [
    'Host linker, symbol and Unicorn checks only. No boot image was packed: ../cpu-mp-field '
    'prepare_control() checks the control link exterior in memory only. Packing a field image is a '
    'separate step and needs the owner\'s consent before any board run.',
    'Replay values are synthetic, not predictions. The replay shows which addresses are read, in which '
    'order, and how they are shown; it cannot show that the addresses are readable in non-secure state '
    'on this board, or that the I2C transfers behave as U-Boot\'s own pin_mux_mmc() transfers do.',
    'The I2C path below dm_i2c_reg_read() (dm_i2c_read, the Tegra I2C driver) is the unmodified control '
    'object code; it is stubbed in the replay, not emulated.',
    'Register meanings come from the stock kernel source and the decoders of ../gpu-pwr-clock and '
    '../gpu-smps45-state; the Tegra124 TRM was not checked here.',
]


def build(work, mutate=True):
    pins = {**mp.PINS, **{p: owner.PINS[p] for p in (mp.BASE / 'passive-acpi.c', mp.BASE / 'board-touch.dtb',
                                                     mp.BASE / 'dsdt-1cpu.aml', owner.GUARD)}}
    for path, expected in pins.items():
        mp.pin(path, expected)
    media, reference = mp.read_json(mp.RECEIPT), mp.read_json(mp.CONTROL / 'verification.json')
    require(media['sha256'] == mp.PINS[mp.SOURCE] and media['gpt_sha256'] == mp.GPT_HASH
            and reference['raw_sha256'] == mp.RAW_HASH
            and reference['map_sha256'] == mp.PINS[mp.CONTROL / 'firmware.nm'], 'input receipts disagree')
    texts = {'gpu-facts.c': mp.regular(FACTS).read_text(), 'observe.h': mp.regular(OBSERVER).read_text()}
    inputs, wrappers, _, _ = mp.prepare_control(work)
    staged, objects, sym, nm = link(work, inputs, wrappers, texts, 'firmware')
    chain, callees, reader_ops = linked_checks(work, sym, 'firmware')
    cases = replay.replay_all(work / 'firmware.bin', nm)
    checks = replay.selftest()
    names = ('_start', 'diagnostic_media', '__wrap_main_loop', 'mocha_show_gpu_facts', 'mocha_gpu_facts', 'puts',
             'printf', 'video_sync_all', 'udelay', 'i2c_get_chip_for_busnum', 'dm_i2c_reg_read', 'dm_i2c_read',
             'do_bootefi_exec')
    return dict(
        format='mocha-gpu-board-facts-1',
        scope='Offline link and replay of a read-only GPU observer; no image, no device.',
        physical_boot=False, image_packed=False, physical_values=None,
        sources={str(p.relative_to(ROOT)): sha(p) for p in
                 (Path(__file__).resolve(), FACTS, OBSERVER, HERE / 'replay.py', mp.LAUNCH,
                  TRIAD / 'cpu-mp-field/build.py', *replay.DECODERS)},
        link=dict(control_inputs=len(inputs), inputs=len(staged), replaced=['diagnostic.o'], added=['gpu-facts.o'],
                  control_raw_sha256=mp.RAW_HASH, raw_sha256=sha(work / 'firmware.bin'),
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest(), **objects),
        symbols={k: hex(sym[k]) for k in names},
        linked_calls=chain, observer_callees=callees, reader_opcodes=reader_ops,
        replay=cases, decoder=checks['decoder'], transcription=checks['transcription'],
        mutations=mutations(work, inputs, wrappers, texts) if mutate else [],
        limits=LIMITS)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--no-mutations', action='store_true')
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-gpu-facts-', dir='/var/tmp') as tmp, \
            contextlib.redirect_stdout(sys.stderr):           # the firmware helpers print progress
        result = build(Path(tmp), mutate=not args.no_mutations)
    text = json.dumps(result, indent=2) + '\n'
    if args.verify:
        require(not args.no_mutations, '--verify runs the mutations')
        require(RECEIPT.is_file() and RECEIPT.read_text() == text, 'receipt.json differs')
        print('OK: %d replay cases, %d mutations rejected; raw %s' % (
            len(result['replay']), len(result['mutations']), result['link']['raw_sha256'][:16]))
    elif args.write:
        require(not args.no_mutations and not RECEIPT.exists(), 'receipt.json exists or mutations skipped')
        RECEIPT.open('x').write(text)
        print('wrote', RECEIPT)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
