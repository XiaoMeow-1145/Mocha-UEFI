#!/usr/bin/python3 -B
"""Offline link of the CPU1-3 board configuration. Never packs a boot image or media.

Starts from the identity control link that ../cpu-mp-field reproduces byte for
byte (the base of the December 7 and December 12 field images), replaces only
the CPU0-only publisher object with ap-publisher.c built with
-DCONFIG_MOCHA_AP_OWNER=1, and adds one object right after it: ap-early.c,
whose mach_cpu_init() replaces the empty weak one of common/board_f.c. Then:
  - compile refusals: ap-publisher.c and ap-early.c without the option, and
    the CPU0-only ../cpu-handoff/board-publisher.c with it, must stop at #error;
  - object checks against the CPU0-only publisher object: new imports,
    exports, which functions changed, where SMC, MCR and register-range
    constants occur (only in the mab_* glue, two listed non-addresses aside;
    no CP15 write added); ap-early.o: no imports, one export, CP15 accesses;
  - linked checks: one SMC in the whole firmware, inside mab_smc; the only
    added MCR is the ACTLR write in mach_cpu_init, which only board_init_f
    calls; the D-cache enable path and the SCTLR writers are those of the
    control link; the glue is called only from the publisher; the resident
    and entry images are embedded byte for byte;
  - replay.py runs the linked mach_cpu_init, then install/remove, in Unicorn
    with CPU1-3 executing the real entry and resident code (see there);
  - mutations of ap-board.c and ap-early.c, each relinked, must fail.
--write creates receipt.json once; --verify compares a fresh run with it.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent


# Scripts this build imports, checked before any of them runs.
SCRIPTS = {
    TRIAD / 'cpu-mp-field/build.py': '9d45b0e58b1ba4656a10392e789d6d8fd7e6144ab1734d2c38adacdf1edf13c3',
    TRIAD / 'cpu-ap-retain/check.py': '97edf845a5983c7e58b50e6514ac91bbdf7e6227c29e443c71ff12b2a36eca11',
    TRIAD / 'cpu-ap-launch/check.py': 'b6fa9ad195cb7c5e14627c03f65b9f94fd1a9e399e8fac2005c9abbd48d6cc23',
    TRIAD / 'cpu-witness-gate/check.py': 'c53902ffc3c9e872d674feb2bea4705f39467399bd6a3bced96f6e0e8c6b7435',
    ROOT / 'windows-desktop/touch-board/handoff_check.py':
        '8279635112237669cfa29731c2b9bd17424aa00893ac440ae5683339d1583498',
    ROOT / 'build/mocha15035-storage/pio-1m/boot-logo/reset-check/check.py':
        'ee1368fa9c3d7745f9e4901ee2758fe650de13c1f4bf4c6bc2267b03d6eb09d3',
}
for _path, _digest in SCRIPTS.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned script changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mp = load('mocha_cpu_mp_field_build', TRIAD / 'cpu-mp-field/build.py')
rc = load('mocha_ap_retain_check', TRIAD / 'cpu-ap-retain/check.py')
lc, wc = rc.lc, rc.wc
fw, require, sha, run, pfx = mp.fw, mp.require, mp.sha, mp.run, mp.pfx
sd = sys.modules['build_sd_diagnostic']
sys.path.insert(0, str(HERE))
import replay  # noqa: E402

RECEIPT = HERE / 'receipt.json'
PUBLISHER, BOARD_C, EARLY = HERE / 'ap-publisher.c', HERE / 'ap-board.c', HERE / 'ap-early.c'
CPU4 = TRIAD / 'cpu-mp-madt/passive-acpi-4cpu.c'
CPU0_ENTRY = TRIAD / 'cpu-handoff/board-publisher.c'
STAGED = {  # staged name -> pinned source
    'witness-gate.c': rc.lc.GATE_C, 'witness-fill.c': rc.lc.FILL_C, 'ap-launch.c': lc.LAUNCH,
    'ap-retain.c': rc.RETAIN, 'ap-board.c': BOARD_C, 'ap-publisher.c': PUBLISHER, 'ap-early.c': EARLY,
}
PINS = {
    **rc.PINS,
    rc.RETAIN: '6ffdf6f7e213d919fc03336e06e572466237e276c7616762fe7efb06f58a9d1d',
    CPU0_ENTRY: 'd68f0acc32edf573181f405c0dfe910292d899d0e5c5eda48d7ff762eda8f7e5',
    **SCRIPTS,
}
CUT = 'static void winacpi_fill(struct winacpi_tables *tables,'
FLAGS = ('-DCONFIG_MOCHA_R7=1', '-DCONFIG_MOCHA_AP_OWNER=1')
# Constants in 0x40000000-0x7fffffff that the CPU1-3 path adds outside mab_* and that are not addresses.
NOT_ADDRESSES = {
    ('winprobe_install_acpi', 0x52370000): 'MAR_GENERATION, ap-retain.c (generation tag | CPU number)',
    ('winprobe_install_acpi', 0x71efffff): 'MAL_PAGE_HIGH 0xf1f00000 in ap-launch.c, compiled as '
                                           'page + 0x80000000 <= 0x71efffff (page in DRAM below the limit)',
}
GLUE = ('mab_now_ms', 'mab_flush', 'mab_clean', 'mab_invalidate', 'mab_barrier', 'mab_non_secure', 'mab_smc',
        'mab_pmc_ok', 'mab_pmc_read', 'mab_pmc_write', 'mab_itargetsr0', 'mab_sgir', 'mab_boot_smp')


def images(work):
    entry, esym = lc.build_entry(work, lc.ENTRY_S.read_text(), 'board')
    resident = wc.RESIDENT.read_bytes()
    rsym = {n: int(a, 16) for a, _, n in (line.split() for line in wc.RESIDENT_NM.read_text().splitlines())}
    return dict(entry=entry, pages=esym['mocha_ap_pages'], entry_sym=esym, resident=resident,
                wait=rsym['resident_wait'], resident_sym=rsym)


def images_inc(img):
    def array(name, data):
        rows = [', '.join('0x%02x' % b for b in data[i:i + 12]) for i in range(0, len(data), 12)]
        return f'static const u8 {name}[] __aligned(4) = {{\n\t' + ',\n\t'.join(rows) + '\n};\n'
    return ('/* Generated by build.py. resident.bin sha256 %s; ap-entry image sha256 %s. */\n'
            % (hashlib.sha256(img['resident']).hexdigest(), hashlib.sha256(img['entry']).hexdigest())
            + '#define MAB_RESIDENT_WAIT 0x%x\n#define MAB_ENTRY_PAGES 0x%x\n' % (img['wait'], img['pages'])
            + array('mab_resident', img['resident']) + array('mab_entry', img['entry']))


def stage(work, img, texts=None):
    cpu4 = CPU4.read_text()
    require(cpu4.count(CUT) == 1, 'cut point in passive-acpi-4cpu.c changed')
    defs = cpu4[:cpu4.index(CUT)]
    (work / 'acpi-4cpu-defs.inc').write_text(defs)
    for name, src in STAGED.items():
        (work / name).write_text(src.read_text())
    for name, text in (texts or {}).items():
        require(name in STAGED, f'not a staged file: {name}')
        (work / name).write_text(text)
    (work / 'ap-images.inc').write_text(images_inc(img))
    return dict(defs_sha256=hashlib.sha256(defs.encode()).hexdigest(), defs_bytes=len(defs.encode()),
                images_inc_sha256=sha(work / 'ap-images.inc'))


def include_flags(work):
    return ('-I' + str(work), '-I' + str(mp.owner.GUARD.parent), '-I' + str(work / 'src' / fw.EFI), '-Werror')


def refused(work, source, flags):
    """Compile that must stop at #error; returns the #error texts."""
    seen = {}

    def capture(args):
        r = subprocess.run(args, cwd=sd.BOARD, env=sd.ENV, capture_output=True, text=True)
        seen.update(rc=r.returncode, err=r.stderr)
        return r.stdout
    saved, sd.run = sd.run, capture
    try:
        fw.compile_object(mp.RECIPE, source, work / 'refused.o', flags)
    finally:
        sd.run = saved
    errors = sorted(set(re.findall(r'#error "([^"]*)"', seen.get('err', ''))))
    require(seen.get('rc') and errors and not (work / 'refused.o').exists(), f'{source.name} was not refused')
    return errors


def objdump_functions(path):
    """{function: [(offset, word, mnemonic, operands)]} from objdump -d (ARM state)."""
    out, cur = {}, None
    for line in run([pfx + 'objdump', '-d', path]).splitlines():
        m = re.match(r'^([0-9a-f]+) <([^>]+)>:$', line)
        if m:
            cur = out.setdefault(m[2], [])
            continue
        m = re.match(r'^\s*([0-9a-f]+):\s+([0-9a-f]{8})\s+(\S+)\s*(.*)$', line)
        if m and cur is not None:
            cur.append((int(m[1], 16), int(m[2], 16), m[3], m[4].split('@')[0].strip()))
    return out


def mmio_constants(funcs):
    """(function, value) for every literal word or immediate in 0x40000000-0x7fffffff (Tegra MMIO)."""
    found = set()
    for f, ins in funcs.items():
        for _, w, op, args in ins:
            values = [w] if op == '.word' else [int(x, 0) & 0xffffffff
                                                 for x in re.findall(r'#(-?(?:0x[0-9a-f]+|\d+))', args)]
            found.update((f, v) for v in values if 0x40000000 <= v < 0x80000000)
    return found


def privileged(funcs):
    smc = sorted({f for f, ins in funcs.items() for i in ins if i[2] == 'smc'})
    mcr = sorted({f for f, ins in funcs.items() for i in ins if i[2] in ('mcr', 'mcrr', 'mcr2')})
    actlr = sorted({f for f, ins in funcs.items() for i in ins if i[2] == 'mcr' and 'cr1, cr0, {1}' in i[3]})
    return smc, mcr, actlr


def cp15(ins, op):
    """CRn, CRm, opc2 of each MRC or MCR (coprocessor 15, opc1 0) in one function."""
    out = []
    for _, _, mnemonic, args in ins:
        if mnemonic == op:
            m = re.fullmatch(r'15, 0, \w+, cr(\d+), cr(\d+), \{(\d)\}', args)
            require(m, f'{op} {args}')
            out.append(tuple(int(x) for x in m.groups()))
    return out


def sctlr_writers(funcs):
    return sorted({f for f, ins in funcs.items() for i in ins if i[2] == 'mcr' and 'cr1, cr0, {0}' in i[3]})


def direct_targets(ins, own):
    out = []
    for _, _, op, args in ins:
        m = re.search(r'<([^>+]+)(?:\+0x[0-9a-f]+)?>', args)
        if op in ('bl', 'b', 'blx') or op.startswith(('b.', 'bne', 'beq', 'bl.')):
            if m and m[1] != own:
                out.append(m[1])
    return out


def entry_path(funcs):
    """Before mach_cpu_init: _start .. _main .. board_init_f, followed through direct calls only."""
    def until(name, target):
        ins = funcs[name]
        at = [i for i, x in enumerate(ins) if x[2] == 'bl' and x[3].endswith(f'<{target}>')]
        require(len(at) == 1, f'{name} calls {target} {len(at)} times')
        return ins[:at[0]]
    require(direct_targets(funcs['reset'], 'reset') == ['save_boot_params'] and
            direct_targets(funcs['save_boot_params'], 'save_boot_params') == ['save_boot_params_ret'],
            'reset path')
    sbpr = funcs['save_boot_params_ret']
    w = [i for i, x in enumerate(sbpr) if x[2] == 'mcr' and x[3].endswith('cr1, cr0, {0}')]
    require(len(w) == 1 and sbpr[w[0] - 1][2:] == ('bic', 'r0, r0, #8192') and
            sbpr[w[0] - 2][2] == 'mrc' and sbpr[w[0] - 2][3].endswith('cr1, cr0, {0}'),
            'the entry SCTLR write is not the V-bit clear')       # start.S: bic r0, #CR_V
    require(direct_targets(sbpr, 'save_boot_params_ret') == ['_main'], 'entry calls other than _main')
    roots = direct_targets(until('_main', 'board_init_f'), '_main') + \
        direct_targets(until('board_init_f', 'mach_cpu_init'), 'board_init_f')
    seen, todo, indirect = set(), list(roots), 0
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        require(f in funcs, f'entry path reaches {f}, not a function')
        seen.add(f)
        indirect += sum(op in ('blx', 'bx') and not args.startswith('lr') and '<' not in args
                        for _, _, op, args in funcs[f])
        todo += direct_targets(funcs[f], f)
    bad = seen & ({*sctlr_writers(funcs), 'dcache_enable', 'icache_enable', 'mmu_setup', 'enable_caches'})
    require(not bad, f'before mach_cpu_init: {sorted(bad)}')
    return dict(roots=roots, functions_reached=len(seen), indirect_branches_not_followed=indirect,
                sctlr_write_at_entry='save_boot_params_ret: mrc SCTLR; bic r0, r0, #8192 (CR_V); mcr SCTLR')


def callers_of(funcs, target):
    return sorted({f for f, ins in funcs.items() for _, _, op, args in ins
                   if op in ('bl', 'b', 'blx') and re.search(r'<%s>' % re.escape(target), args)})


def object_checks(obj, control):
    """ap-publisher.o against the CPU0-only publisher object it replaces."""
    def undefined(o):
        return set(run([pfx + 'nm', '-u', o]).split()[1::2])

    def exports(o):
        return sorted(run([pfx + 'nm', '--defined-only', '-g', o]).split()[2::3])
    funcs, base = objdump_functions(obj), objdump_functions(control)
    new_imports = sorted(undefined(obj) - undefined(control))
    require(new_imports == ['get_timer', 'memcmp', 'mocha_ap_early', 'ofnode_first_subnode', 'ofnode_next_subnode'],
            f'new imports {new_imports}')   # clock; page compare; ap-early.c record; DT /cpus walk
    require(not undefined(control) - undefined(obj), 'an import of the CPU0-only publisher disappeared')
    require(exports(obj) == exports(control) == ['winprobe_install_acpi', 'winprobe_remove_acpi'], 'exports')
    smc, mcr, actlr = privileged(funcs)
    bsmc, bmcr, bactlr = privileged(base)      # CNTV writes in winprobe_timer_before_ebs
    require(not bsmc and not bactlr, 'the CPU0-only publisher already has SMC or ACTLR writes')
    require(smc == ['mab_smc'] and mcr == bmcr and not actlr, f'SMC in {smc}, MCR in {mcr}')
    require(cp15(funcs['mab_boot_smp'], 'mrc') == [(1, 0, 1)], 'mab_boot_smp reads ACTLR only')
    same = sorted(f for f in set(funcs) & set(base) if [i[1:] for i in funcs[f]] == [i[1:] for i in base[f]])
    changed = sorted(set(funcs) & set(base) - set(same))
    added = mmio_constants(funcs) - mmio_constants(base)
    outside = {(f, v) for f, v in added if not f.startswith('mab_')}
    require(outside == set(NOT_ADDRESSES), f'register-range constant outside the board glue: {outside}')
    return dict(new_imports=new_imports, exports=exports(obj), smc_in=smc, cp15_write_in=mcr,
                functions_identical_to_cpu0_publisher=same, functions_changed=changed,
                functions_added=sorted(set(funcs) - set(base)), functions_dropped=sorted(set(base) - set(funcs)),
                actlr_write_in=actlr, mab_boot_smp_cp15_reads=['ACTLR'],
                added_register_range_constants=sorted(f'{f}: 0x{v:08x}' for f, v in added),
                not_addresses={f'{f}: 0x{v:08x}': why for (f, v), why in sorted(NOT_ADDRESSES.items())},
                cpu0_publisher_register_range_constants=sorted(f'{f}: 0x{v:08x}' for f, v in mmio_constants(base)))


def early_checks(obj):
    """ap-early.o on its own: mach_cpu_init and the 12-byte record it writes, nothing else."""
    funcs = objdump_functions(obj)
    imports = run([pfx + 'nm', '-u', obj]).split()[1::2]
    exports = run([pfx + 'nm', '--defined-only', '-g', obj]).split()[2::3]
    require(not imports and exports == ['mach_cpu_init', 'mocha_ap_early'] and list(funcs) == ['mach_cpu_init'],
            f'ap-early.o imports {imports}, exports {exports}, functions {list(funcs)}')
    sections = {f[1]: int(f[2], 16) for f in (x.split() for x in run([pfx + 'objdump', '-h', obj]).splitlines())
                if len(f) >= 7 and f[0].isdigit()}
    data = run([pfx + 'objdump', '-s', '-j', '.data', obj])
    require(sections.get('.data') == 12 and sections.get('.bss') == 0 and
            re.search(r'\n 0000 ffffffff ffffffff ffffffff ', data), 'mocha_ap_early is not 12 bytes of ~0 in .data')
    relocs = re.findall(r'^[0-9a-f]+ (R_ARM_\w+)\s+(\S+)$', run([pfx + 'objdump', '-r', obj]), re.M)
    require(relocs == [('R_ARM_ABS32', 'mocha_ap_early')], f'ap-early.o relocations {relocs}')
    ins = funcs['mach_cpu_init']
    smc, mcr, actlr = privileged(funcs)
    reads, writes = cp15(ins, 'mrc'), cp15(ins, 'mcr')
    require(not smc and mcr == actlr == ['mach_cpu_init'] and writes == [(1, 0, 1)], f'ap-early.o writes {writes}')
    require(sorted(reads) == [(1, 0, 0), (1, 0, 1), (1, 1, 2)], f'ap-early.o reads {reads}')
    require(mmio_constants(funcs) == {('mach_cpu_init', 0x7000e000)}, 'ap-early.o register constants')
    loads = [args for _, _, op, args in ins if op.startswith('ldr')]
    require(len(loads) == 3 and sum(a.startswith('r') and a.endswith(', #1080]') for a in loads) == 1 and
            sum('[pc, #' in a for a in loads) == 2, f'ap-early.o loads {loads}')   # two literals, PMC +0x438
    base = next(a.split(',')[0] for _, _, op, a in ins if op == 'ldr' and '[pc, #' in a)   # first: the record
    words = 0
    for _, _, op, args in ins:
        if op.startswith(('st', 'push')):
            if op == 'stm' and re.fullmatch(re.escape(base) + r', \{(r\d+(?:, r\d+)*)\}', args):
                words += args.count(',')
            elif op == 'str' and re.fullmatch(r'r\d+, \[' + re.escape(base) + r'(?:, #[048])?\]', args):
                words += 1
            else:
                require(False, f'mach_cpu_init store {op} {args}')
    require(words == 3, f'mach_cpu_init stores {words} words')
    require(not any(i[2] in ('ldm', 'pop') or re.search(r'\bsp\b', i[3]) for i in ins), 'mach_cpu_init uses the stack')
    return dict(imports=imports, exports=exports, cp15_reads=['SCTLR', 'ACTLR', 'NSACR'], cp15_writes=['ACTLR'],
                register_constants=['mach_cpu_init: 0x7000e000 (PMC page; one load at +0x438, PWRGATE_STATUS)'],
                instructions=len(ins), record='mocha_ap_early: 12 bytes in .data, initially ~0 x 3',
                stores='three words, all into mocha_ap_early; no stack')


def linked_checks(work, img, control_elf):
    """The whole linked firmware: one SMC, MCR only in the glue, glue called only from the publisher."""
    elf = work / 'firmware.elf'
    raw = (work / 'firmware.bin').read_bytes()
    sizes = {}
    for line in run([pfx + 'nm', '-n', '-S', '--defined-only', elf]).splitlines():
        f = line.split()
        if len(f) == 4:
            sizes.setdefault(f[3], []).append((int(f[0], 16), int(f[1], 16)))
    one = {}
    for name in (*GLUE, 'mab_resident', 'mab_entry', 'winprobe_install_acpi', 'winprobe_remove_acpi',
                 'mach_cpu_init'):
        entries = sizes.get(name, [])
        if name in ('mab_pmc_ok', 'mab_flush') and not entries:     # may be inlined into the glue
            continue
        require(len(entries) == 1, f'linked symbol {name}: {entries}')
        one[name] = entries[0]
    funcs, base = objdump_functions(elf), objdump_functions(control_elf)
    smc, mcr, actlr = privileged(funcs)
    bsmc, bmcr, _ = privileged(base)
    require(smc == sorted([*bsmc, 'mab_smc']) and 'mab_smc' not in bsmc, f'SMC in {smc}')
    require(mcr == sorted([*bmcr, 'mach_cpu_init']) and actlr == ['mach_cpu_init'], f'MCR in {mcr}')
    weak = [x.split() for x in run([pfx + 'nm', '--defined-only', control_elf]).splitlines()]
    require([w[1] for w in weak if w[2:] == ['mach_cpu_init']] == ['W'], 'control mach_cpu_init is not the weak default')
    require(len(base['mach_cpu_init']) <= 2, 'control mach_cpu_init is not empty')
    order = dict(mach_cpu_init=callers_of(funcs, 'mach_cpu_init'), dcache_enable=callers_of(funcs, 'dcache_enable'),
                 enable_caches=callers_of(funcs, 'enable_caches'))
    require(order['mach_cpu_init'] == ['board_init_f'], f'mach_cpu_init called from {order["mach_cpu_init"]}')
    require(all(order[k] == callers_of(base, k) for k in ('dcache_enable', 'enable_caches')),
            'D-cache enable path changed')
    require('board_init_f' not in order['dcache_enable'] + order['enable_caches'], 'board_init_f enables the D-cache')
    require(sctlr_writers(funcs) == sctlr_writers(base), 'SCTLR writers changed')
    before = entry_path(funcs)
    syms = {f[2]: (int(f[0], 16), f[1]) for f in (x.split() for x in run([pfx + 'nm', '--defined-only', elf]).splitlines())
            if len(f) == 3}
    rec, kind = syms['mocha_ap_early']
    require(kind == 'D' and syms['__image_copy_start'][0] <= rec and rec + 12 <= syms['__image_copy_end'][0] and
            raw[rec - syms['_start'][0]:][:12] == b'\xff' * 12, 'mocha_ap_early is not initialised .data that relocation copies')
    n_smc = sum(i[2] == 'smc' for i in funcs['mab_smc'])
    require(n_smc == 1, 'mab_smc has one SMC')
    callers = {}
    for f, ins in funcs.items():
        for _, _, op, args in ins:
            m = re.search(r'<(mab_[a-z0-9_]+)(?:\+0x[0-9a-f]+)?>', args)
            if m and op in ('bl', 'b', 'blx') and not f.startswith('mab_'):
                callers.setdefault(m[1], set()).add(f)
            if m and op in ('bl', 'b') and f.startswith('mab_') and m[1] != f:
                callers.setdefault(m[1], set()).add(f)
    outside = {k: sorted(v) for k, v in callers.items()
               if v - {'winprobe_install_acpi', 'winprobe_remove_acpi', 'mwg_poll.constprop.0', 'mwg_core_ok',
                       'mab_clean', 'mab_invalidate', 'mab_pmc_read', 'mab_pmc_write'}}
    require(not outside, f'glue reached from outside the publisher: {outside}')
    data = {}
    for line in run([pfx + 'objdump', '-h', elf]).splitlines():
        f = line.split()
        if len(f) >= 6 and f[1].startswith('.'):
            data[f[1]] = (int(f[3], 16), int(f[5], 16), int(f[2], 16))
    elf_bytes = elf.read_bytes()
    for name, image in (('mab_resident', img['resident']), ('mab_entry', img['entry'])):
        addr, size = one[name]
        require(size == len(image), f'{name} size')
        loc = next(((vma, off) for vma, off, sz in data.values() if vma <= addr < vma + sz), None)
        require(loc is not None, f'{name} section')
        at = loc[1] + addr - loc[0]
        require(elf_bytes[at:at + size] == image, f'{name} bytes in the ELF')
        require(raw.count(image) == 1, f'{name} once in the raw image')
    return dict(smc_functions=smc, mcr_functions=mcr, actlr_write_in=actlr, callers=order,
                sctlr_write_in=sctlr_writers(funcs), before_mach_cpu_init=before,
                mocha_ap_early=dict(address=hex(rec), section='.data, inside __image_copy_start..__image_copy_end',
                                    raw_bytes='ff x 12'),
                glue_callers={k: sorted(v) for k, v in sorted(callers.items())},
                embedded_images_exact=True,
                symbols={k: hex(v[0]) for k, v in sorted(one.items())}), one


def link(work, control_inputs, wrappers, img, texts=None, tag='firmware'):
    staged = stage(work, img, texts)
    obj, early = work / f'ap-publisher-{tag}.o', work / f'ap-early-{tag}.o'
    fw.compile_object(mp.RECIPE, work / 'ap-publisher.c', obj, (*FLAGS, *include_flags(work)))
    fw.compile_object(mp.RECIPE, work / 'ap-early.c', early, (*FLAGS, *include_flags(work)))
    inputs = list(control_inputs)
    fw.replace(inputs, work / 'ownerless-acpi.o', obj)
    at = inputs.index(str(obj))
    inputs.insert(at + 1, str(early))
    require(inputs[:at] == control_inputs[:at] and inputs[at + 2:] == control_inputs[at + 1:] and
            len(inputs) == len(control_inputs) + 1, 'more than the publisher replaced and ap-early.o added')
    require(not any(re.search(r'(ap_entry|parking_v1|resident|tegra124_late|query|facts)[.]o$', x)
                    for x in inputs), 'unexpected object in the board link')
    sym = fw.link(work, inputs, tag, wrappers)
    if tag != 'firmware':
        for suffix in ('.elf', '.bin'):
            (work / (tag + suffix)).replace(work / ('firmware' + suffix))
    return staged, (obj, early), inputs, sym


def replay_linked(work, nm, dt, img, one):
    names = (lc.enum(lc.LAUNCH.read_text(), 'mal_result', 'MAL_'), lc.enum(lc.GATE_C.read_text(), 'mwg_result', 'MWG_'))
    return replay.Linked(work / 'firmware.bin', nm, dt.read_bytes(), img, one, lc, wc, names)


def build(work, mutate=True):
    for path, digest in PINS.items():
        require(sha(path) == digest, f'pinned input changed: {path}')
    img = images(work)
    control_inputs, wrappers, dt, _ = mp.prepare_control(work)
    stage(work, img)                                     # for the refusal compiles
    refusals = dict(
        ap_publisher_without_option=refused(work, work / 'ap-publisher.c',
                                            ('-DCONFIG_MOCHA_R7=1', *include_flags(work))),
        ap_early_without_option=refused(work, work / 'ap-early.c', ('-DCONFIG_MOCHA_R7=1', *include_flags(work))),
        cpu0_entry_with_option=refused(work, CPU0_ENTRY, (*FLAGS, *include_flags(work))),
    )
    staged, (obj, early), inputs, sym = link(work, control_inputs, wrappers, img)
    objects = object_checks(obj, work / 'ownerless-acpi.o')
    objects['ap_early'] = early_checks(early)
    linked, one = linked_checks(work, img, work / 'control.elf')
    nm = run([pfx + 'nm', '-n', '--defined-only', work / 'firmware.elf'])
    cases = replay_linked(work, nm, dt, img, one).run_all()
    result = dict(
        schema='mocha-ap-board/1',
        status='Host link and replay only. No boot image was packed; nothing ran on a device.',
        sources={str(p.relative_to(ROOT)): sha(p) for p in (PUBLISHER, BOARD_C, EARLY, HERE / 'build.py',
                                                            HERE / 'replay.py')},
        pinned_inputs={str(p.relative_to(ROOT)): d for p, d in sorted(PINS.items(), key=lambda x: str(x[0]))},
        staged=staged, compile_flags=list(FLAGS), compile_refusals=refusals,
        images=dict(resident_sha256=hashlib.sha256(img['resident']).hexdigest(), resident_bytes=len(img['resident']),
                    resident_wait=hex(img['wait']), entry_sha256=hashlib.sha256(img['entry']).hexdigest(),
                    entry_bytes=len(img['entry']), entry_pages_offset=hex(img['pages'])),
        link=dict(control_inputs=len(control_inputs), inputs=len(inputs), replaced=['ownerless-acpi.o'],
                  added=['ap-early.o, right after the publisher'], object_sha256=sha(obj),
                  early_object_sha256=sha(early), raw_sha256=sha(work / 'firmware.bin'),
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest()),
        object_checks=objects, linked_checks=linked, replay=cases, limits=LIMITS)
    if mutate:
        result['mutations'] = mutations(work, control_inputs, wrappers, img, dt)
    return result


LIMITS = [
    'Unicorn replay: EFI services, console, clock, cache maintenance, HIDREV, MC, PMC and GICD are models '
    '(replay.py); CPU1-3 have the limits of ../cpu-ap-launch (monitor exit state fixed, PMC, SGI '
    'delivery, coherency and timing modelled).',
    'CPU0 ACTLR.SMP is set by mach_cpu_init() in board_init_f(), before board_init_r() turns on the MMU '
    'and D-cache. That both are off at that point on the board was not read there: it follows from the '
    'stock loader starting this image as it starts a Linux kernel (MMU and D-cache off) and from '
    'CONFIG_SKIP_LOWLEVEL_INIT=y. mach_cpu_init() reads SCTLR and writes nothing if M or C is set; the '
    'replay\'s SCTLR at that point is a fixture. The publisher only reads the bit back and keeps CPU0-only '
    'publication if it is clear. The erratum 799270 model only checks that a device read comes shortly '
    'before the write.',
    'The Cortex-A15 TRM text for ACTLR.SMP has not been checked here.',
    'No boot image was packed. ../cpu-mp-field prepare_control() checks the control link exterior in '
    'memory only. Packing a field image is a separate step and needs the owner\'s consent before any '
    'board run.',
]

MUTATIONS = [
    ('gate invalidates an empty range', 'ap-board.c',
     'MAB_FN void mab_invalidate(void *ctx, const void *start, u32 len)\n{\n\t(void)ctx;\n\tmab_flush(start, len);',
     'MAB_FN void mab_invalidate(void *ctx, const void *start, u32 len)\n{\n\t(void)ctx;\n\t(void)len;\n\tmab_flush(start, 0);'),
    ('clean without widening to cache lines', 'ap-board.c',
     '\tulong lo = (ulong)start & ~(ulong)(MAB_LINE - 1);\n\tulong hi = ((ulong)start + len + MAB_LINE - 1) & ~(ulong)(MAB_LINE - 1);',
     '\tulong lo = (ulong)start;\n\tulong hi = (ulong)start + len;'),
    ('SMC with r1 and r2 swapped', 'ap-board.c',
     '\tregister u32 r1 asm("r1") = arg1;\n\tregister u32 r2 asm("r2") = arg2;',
     '\tregister u32 r1 asm("r1") = arg2;\n\tregister u32 r2 asm("r2") = arg1;'),
    ('publisher ignores the ACTLR.SMP it reads', 'ap-board.c',
     '\tif (actlr & MAB_ACTLR_SMP)\n\t\treturn true;', '\tif (actlr | MAB_ACTLR_SMP)\n\t\treturn true;'),
    ('PMC at the APB misc page base', 'ap-board.c', '#define MAB_PMC\t\t\tNV_PA_PMC_BASE\t\t\t/* 0x7000e400 */',
     '#define MAB_PMC\t\t\t0x7000e000u'),
    ('SGI through GICD_SGIR + 4', 'ap-board.c', '\twritel(value, MAB_GICD + GICD_SGIR);',
     '\twritel(value, MAB_GICD + GICD_SGIR + 4);'),
    ('set SMP with the MMU or D-cache on', 'ap-early.c',
     '\tif (sctlr & (MAE_SCTLR_M | MAE_SCTLR_C) ||', '\tif ((sctlr & 0) ||'),
    ('write ACTLR without NSACR.NS_SMP', 'ap-early.c',
     '\t    !(nsacr & MAE_NSACR_NS_SMP))', '\t    !(nsacr | MAE_NSACR_NS_SMP))'),
    ('no device read before the SMP write', 'ap-early.c',
     '\tactlr |= MAE_ACTLR_SMP | (readl(MAE_PWRGATE_STATUS) & 0);', '\tactlr |= MAE_ACTLR_SMP;'),
    ('SMP taken as ACTLR bit 5', 'ap-early.c', '#define MAE_ACTLR_SMP\t\tBIT(6)', '#define MAE_ACTLR_SMP\t\tBIT(5)'),
    ('early initcall reports failure', 'ap-early.c', '\tisb();\n\treturn 0;', '\tisb();\n\treturn 1;'),
    ('early readings not recorded', 'ap-early.c',
     '\tmocha_ap_early[0] = sctlr;\n\tmocha_ap_early[1] = actlr;\n\tmocha_ap_early[2] = nsacr;\n', ''),
    ('publisher prints the record out of order', 'ap-board.c',
     '\t       mocha_ap_early[0], mocha_ap_early[1], mocha_ap_early[2]);',
     '\t       mocha_ap_early[0], mocha_ap_early[2], mocha_ap_early[1]);'),
]


def mutations(work, control_inputs, wrappers, img, dt):
    out = []
    for i, (label, name, old, new) in enumerate(MUTATIONS):
        text = STAGED[name].read_text()
        require(text.count(old) == 1, f'mutation anchor missing: {label}')
        changed = text.replace(old, new)
        if 'MAB_PMC\t\t\t0x7000e000u' in changed:
            changed = changed.replace('_Static_assert(MAB_PMC == 0x7000e400, "Tegra124 PMC");\n', '')
        try:
            _, _, _, sym = link(work, control_inputs, wrappers, img, {name: changed}, tag=f'mut{i}')
            _, one = linked_checks(work, img, work / 'control.elf')
            nm = run([pfx + 'nm', '-n', '--defined-only', work / 'firmware.elf'])
            replay_linked(work, nm, dt, img, one).run_all()
        except (ValueError, replay.Failure) as exc:
            out.append(dict(mutation=label, file=name, rejected_by=str(exc)[:300]))
            continue
        raise SystemExit(f'FAIL: mutation survived: {label}')
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--no-mutations', action='store_true')
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-ap-board-', dir='/var/tmp') as tmp, \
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
