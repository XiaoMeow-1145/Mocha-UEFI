#!/usr/bin/python3 -B
"""Link the desktop firmware of ../mem-top-2 plus cpufreq.c, and check it on the host.

Second build of ../cpu-freq-1020: cpufreq.c is byte-identical; the baseline is ../mem-top-2 (4 CPUs and 1.94 GB on
the board, 2026-12-22 01:04) instead of ../mem-top, whose image had one CPU.

cpufreq.c raises the CPU PLL from 696 MHz to 1020 MHz at start-up, only if everything it reads first is
what the board showed on 2026-12-21 (../cpu-volt-probe). It is reached through ld --wrap=efi_watchdog_register.

Checks added here, on the linked image:
  * ../mem-top's own build and checks run unchanged on this link (its symbol allowance widened by ours)
  * symbols differ from ../mem-top's image only by cpufreq.c's; nothing of it is in the run-time image
  * the wrapper is called only by efi_init_obj_list
  * emulation of the real linked code with a model of the PLL lock bit: the exact order of register writes
    in the good case; that PLLX is never written while the CPU run source is PLLX; that the run source goes
    back to PLLX only while PLLX is enabled and locked; that nothing at all is written for each of the nine
    start-state checks; and the two no-lock cases

  build.py            print the receipt
  build.py --write    write receipt.json and the output directory (both must not exist)
  build.py --verify   rebuild and compare with both

Host only. No boot image is packed here; nothing runs on a device; no card is read or written.
"""
import argparse, contextlib, hashlib, importlib.util, json, os, re, sys, tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent
MTDIR = TRIAD / 'mem-top-2'
OUT = ROOT / 'build/windows-triad-r7/ap-desk4-freq1020-2'
RECEIPT = HERE / 'receipt.json'
PINNED = {
    MTDIR / 'build.py': '8364a1a88c382321d74653a992104bc4136c7789a54e506cdf5168478396325a',
    MTDIR / 'memtop.c': '8239df96b8efa38104c23607a69ed3da32a32bb1d1506fba9800742254c3c48d',
    MTDIR / 'receipt.json': '9ce23f3ae9ecee940f8b1cca099b688301810af9bb47691d658efabff535d3aa',
    TRIAD / 'cpu-freq-1020/cpufreq.c': '14331a584c63f884b3a258ee8e20dd5eb530190cd56310ef9f39f3e2a163ac42',
}
OURS = {'__wrap_efi_watchdog_register', 'mocha_cpufreq', 'mocha_cpufreq_state', 'mocha_cpufreq_why', 'mocha_cpufreq_base'}
LOCAL = {'relock', 'start_state'}
CAR = 0x60006000
OSC, PLLP, PLLX, BURST, DIVIDER, MISC3 = CAR + 0x050, CAR + 0x0a0, CAR + 0x0e0, CAR + 0x368, CAR + 0x36c, CAR + 0x518
GOOD = {OSC: 0x80000011, PLLP: 0x4800aa01, PLLX: 0x48107401, BURST: 0x20008888, DIVIDER: 0x80000000, MISC3: 0}
ENABLE, LOCK = 1 << 30, 1 << 27
ON_PLLX, ON_PLLP = 0x20008888, 0x20008848
NEW = 0x4010aa01           # enable, P 1, N 170, M 1
OLD = 0x40107401
FAIL_HOLD = 8


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


for _p, _d in PINNED.items():
    if sha(_p) != _d:
        raise SystemExit(f'FAIL: pinned file changed: {_p}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mt = load('mocha_memtop2_build_for_cpufreq', MTDIR / 'build.py')
d4, fw, ab, require = mt.d4, mt.fw, mt.ab, mt.require


def emulate(work):
    import handoff_check as hc
    from unicorn import UC_HOOK_MEM_WRITE
    board = hc.board
    symbols = board.syms(work / 'firmware.elf')

    def run(name, regs=None, pllp_hz=408000000, pmic_rc=0, force=0xc2, volt=0x38, locks=(170, 116)):
        vm = hc.machine(work / 'firmware.bin', symbols)
        s = vm.s
        for v in ('mocha_cpufreq_state', 'mocha_cpufreq_why', 'mocha_cpufreq_base'):
            vm.put(s[v], 0)
        vm.uc.mem_map(CAR, 0x1000)
        for a, v in {**GOOD, **(regs or {})}.items():
            vm.put(a, v)
        seen = dict(real=0, writes=[], lines=[], delays=[], pmic=[], sync=0)
        handle = 0x7f000040

        def real(*_):
            seen['real'] += 1
            return 0

        def delay(us, *_):                               # the model of the PLL: lock follows enable and N
            seen['delays'].append(us)
            base = vm.get(PLLX)
            if base & ENABLE and (base >> 8) & 0xff in locks:
                vm.put(PLLX, base | LOCK)
            else:
                vm.put(PLLX, base & ~LOCK)
            return 0

        def by_name(uclass, name_ptr, out, *_):
            if not pmic_rc:
                vm.put(out, handle)
            return pmic_rc

        def pmic_read(dev, reg, *_):
            require(dev == handle, 'PMIC handle')
            seen['pmic'].append(reg)
            return {0x22: force, 0x23: volt}[reg]

        def puts(text, *_):
            seen['lines'].append(bytes(vm.uc.mem_read(text, 96)).split(b'\0')[0].decode())
            return 0

        def sync(*_):
            seen['sync'] += 1
            return 0

        def wr(uc, op, addr, size, value, _):
            if addr >= 0x60000000 and not (vm.base <= addr < vm.base + vm.image_size):
                require(size == 4, 'write size')
                burst, base = vm.get(BURST), vm.get(PLLX)
                if addr == PLLX:
                    require(burst == ON_PLLP, f'{name}: PLLX written while the CPU runs from it')
                elif addr == BURST:
                    require(value in (ON_PLLP, ON_PLLX), f'{name}: burst value {value:#x}')
                    require(value == ON_PLLP or (base & ENABLE and base & LOCK and (base >> 8) & 0xff in (116, 170)),
                            f'{name}: back to PLLX while it is not locked')
                else:
                    require(False, f'{name}: write to {addr:#x}')
                seen['writes'].append((addr - CAR, value & 0xffffffff))
        for sym, fn in (('efi_watchdog_register', real), ('uclass_get_device_by_name', by_name),
                        ('pmic_reg_read', pmic_read), ('puts', puts), ('udelay', delay), ('video_sync_all', sync),
                        ('clock_get_rate', lambda *_: pllp_hz)):
            vm.intercept(sym, fn)
        hook = vm.uc.hook_add(UC_HOOK_MEM_WRITE, wr)
        require(vm.run(s['__wrap_efi_watchdog_register'], count=4_000_000) == 0, name + ': return value')
        vm.uc.hook_del(hook)
        require(seen['real'] == 1 and seen['sync'] == 1 and len(seen['lines']) == 1, f'{name}: {seen}')
        state, why = vm.get(s['mocha_cpufreq_state']), vm.get(s['mocha_cpufreq_why'])
        held = sum(1 for d in seen['delays'] if d == 1000000)
        require(held == (0 if state == 1 else FAIL_HOLD), name + ': hold')
        return dict(state=state, why=why, writes=[[hex(a), hex(v)] for a, v in seen['writes']],
                    pllx_base_at_end=hex(vm.get(PLLX)), burst_at_end=hex(vm.get(BURST)), line=seen['lines'][0].rstrip(),
                    pmic_registers_read=[hex(x) for x in seen['pmic']], lock_polls=sum(1 for d in seen['delays'] if d == 10))

    out = {}
    good = run('board as probed')
    step = [['0x368', hex(ON_PLLP)], ['0xe0', hex(0x08107401)], ['0xe0', hex(0x0810aa01)], ['0xe0', hex(NEW | LOCK)], ['0x368', hex(ON_PLLX)]]   # the stale read-only lock bit is written back, as the kernel does
    require(good['state'] == 1 and good['why'] == 0 and good['writes'] == step and
            good['pllx_base_at_end'] == hex(NEW | LOCK) and good['burst_at_end'] == hex(ON_PLLX) and
            good['lock_polls'] == 1 and good['pmic_registers_read'] == ['0x22', '0x23'] and
            good['line'] == 'MCF state=1 why=0 base=4810aa01 burst=20008888', f'good case: {good}')
    out['board as probed'] = good
    refused = {
        '1 oscillator not 12 MHz': dict(regs={OSC: 0x00000011}),
        '2 PLLX not the boot setting': dict(regs={PLLX: 0x48106401}),
        '2 PLLX not locked': dict(regs={PLLX: 0x40107401}),
        '3 PLLX in IDDQ': dict(regs={MISC3: 8}),
        '4 CPU not on PLLX': dict(regs={BURST: 0x2000ffff}),
        '5 CPU clock divided': dict(regs={DIVIDER: 0x80000001}),
        '6 PLLP off': dict(regs={PLLP: 0x0800aa01}),
        '7 PLLP not 408 MHz': dict(pllp_hz=216000000),
        '8 PMIC not found': dict(pmic_rc=-19),
        '9 VOLTAGE selector below 1.00 V': dict(volt=0x37),
        '9 FORCE selector below 1.00 V': dict(force=0xb7),
        '9 VOLTAGE range bit set': dict(volt=0xb8),
    }
    for name, kw in refused.items():
        r = run(name, **kw)
        require(r['state'] == 2 and r['why'] == int(name[0]) and not r['writes'], f'{name}: {r}')
        out[name] = dict(state=2, why=r['why'], writes=[], line=r['line'])
    back = run('new setting does not lock', locks=(116,))
    require(back['state'] == 3 and back['writes'] == step[:4] + [['0xe0', hex(0x0010aa01)], ['0xe0', hex(0x00107401)],
            ['0xe0', hex(OLD)], ['0x368', hex(ON_PLLX)]] and back['pllx_base_at_end'] == hex(OLD | LOCK) and
            back['burst_at_end'] == hex(ON_PLLX) and back['lock_polls'] == 201, f'restore case: {back}')
    out['new setting does not lock'] = back
    stuck = run('nothing locks', locks=())
    require(stuck['state'] == 4 and stuck['burst_at_end'] == hex(ON_PLLP) and stuck['writes'][0] == step[0] and
            all(w[0] == '0xe0' for w in stuck['writes'][1:]) and stuck['lock_polls'] == 400, f'stuck case: {stuck}')
    out['nothing locks'] = stuck
    return out


def build(work):
    obj = work / 'cpufreq.o'
    fw.compile_object('common/.main.o.cmd', HERE / 'cpufreq.c', obj, ('-Werror',))
    link, seen = fw.link, {}

    def with_freq(w, inputs, name, extra_wrap):
        if name == 'desk4':
            inputs = [*inputs[:-2], str(obj), *inputs[-2:]]
            extra_wrap = (*extra_wrap, 'efi_watchdog_register')
            seen['inputs'] = list(inputs)
        return link(w, inputs, name, extra_wrap)
    fw.link, allowed = with_freq, mt.LOCAL
    mt.LOCAL = allowed | OURS | LOCAL
    try:
        with contextlib.redirect_stdout(sys.stderr):
            base, files = mt.build(work)
    finally:
        fw.link, mt.LOCAL = link, allowed
    require(seen and seen['inputs'][-3] == str(obj) and sum(x == str(obj) for x in seen['inputs']) == 1, 'link inputs')
    prev = json.loads((MTDIR / 'receipt.json').read_text())
    base = json.loads(json.dumps(base))
    moved = sorted(k for k in prev if k not in ('link', 'outputs', 'desk4', 'memtop', 'sources') and base[k] != prev[k])
    require(not moved and base['memtop'] == prev['memtop'] and
            base['link']['memtop_object_sha256'] == prev['link']['memtop_object_sha256'] and
            base['link']['reset_object_sha256'] == prev['link']['reset_object_sha256'],
            f'../mem-top results differ on this link: {moved}')
    raw, nm = files['firmware.bin'], files['firmware.nm'].decode()
    old_nm = (ROOT / 'build/windows-triad-r7/ap-desk4-memtop-2/firmware.nm').read_text()

    def table(text):
        return {f[2]: (int(f[0], 16), f[1]) for f in (line.split() for line in text.splitlines()) if len(f) == 3}
    a, b = table(old_nm), table(nm)
    gained = set(b) - set(a)
    require(OURS <= gained <= OURS | LOCAL and not set(a) - set(b), f'symbols: {set(a) ^ set(b)}')
    lo, hi = b['__efi_runtime_start'][0], b['__efi_runtime_stop'][0]
    require(not any(lo <= b[k][0] < hi for k in gained), 'cpufreq.c reached the run-time image')
    funcs = ab.objdump_functions(work / 'firmware.elf')
    mine = [f for f in ('mocha_cpufreq', 'relock', 'start_state') if f in funcs]
    calls = sorted(set().union(*(set(d4.callees(funcs, f)) for f in mine)) - set(mine))
    require(set(calls) <= {'uclass_get_device_by_name', 'pmic_reg_read', 'snprintf', 'puts', 'clock_get_rate',
                           'video_sync_all', 'udelay'} and {'pmic_reg_read', 'clock_get_rate', 'udelay'} <= set(calls) and
            sorted(set(d4.callees(funcs, '__wrap_efi_watchdog_register'))) == ['efi_watchdog_register', 'mocha_cpufreq'] and
            ab.callers_of(funcs, '__wrap_efi_watchdog_register') == ['efi_init_obj_list'] and
            ab.callers_of(funcs, 'efi_watchdog_register') == ['__wrap_efi_watchdog_register'] and
            ab.callers_of(funcs, 'mocha_cpufreq') == ['__wrap_efi_watchdog_register'], f'calls: {calls}')
    for f in (*mine, '__wrap_efi_watchdog_register'):
        ops = [i[2] for i in funcs[f]]
        require(not any(re.fullmatch(r'svc|smc|hvc|mcr|mrc', o) for o in ops), f'{f}: {ops}')
    result = dict(
        schema='mocha-ap-desk4-freq1020-link/2',
        status='Host link and emulation only. No boot image was packed by this script; nothing ran on a device; '
               'no card was read or written.',
        sources={str(p.relative_to(ROOT)): sha(p) for p in (HERE / 'build.py', HERE / 'cpufreq.c')},
        pinned={str(p.relative_to(ROOT)): sha(p) for p in PINNED},
        baseline=dict(receipt=str((MTDIR / 'receipt.json').relative_to(ROOT)), raw_sha256=prev['link']['raw_sha256'],
                      note='the link inside image 97b78adf..., which ran on the board on 2026-12-22 01:04 with 4 CPUs and 1.94 GB',
                      cpufreq_c_same_as_first_build=sha(HERE / 'cpufreq.c') == PINNED[TRIAD / 'cpu-freq-1020/cpufreq.c'],
                      mem_top_results_equal_on_this_link=True),
        link=dict(added_to_baseline=['cpufreq.o'], wrapped=['efi_watchdog_register'], cpufreq_object_sha256=sha(obj),
                  raw_sha256=hashlib.sha256(raw).hexdigest(), raw_bytes=len(raw),
                  baseline_raw_bytes=prev['link']['raw_bytes'],
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest(), symbols_gained=sorted(gained), symbols_lost=[]),
        cpufreq=dict(calls=calls, wrapper_callers=['efi_init_obj_list'], in_runtime_image=False,
                     from_hz=696000000, to_hz=1020000000, pllx='12 MHz, M 1, N 116 -> 170, P 1 (VCO 1392 -> 2040 MHz)',
                     supply='not changed; both selectors must read 1.00 V or more or nothing is written',
                     registers_written=['CCLKG_BURST_POLICY 0x368 (run source only)', 'PLLX_BASE 0x0e0'],
                     states={'1': 'at 1020 MHz', '2': 'start state not as expected, nothing written',
                             '3': 'new setting did not lock, 696 MHz restored', '4': 'neither locked, CPU left on PLLP 408 MHz'},
                     reference='tegra12_pllxc_clk_set_rate and tegra12_super_clk_set_parent, Android kernel tegra12_clocks.c; '
                               'pll_x vco_min 1200 MHz, vco_max 3000 MHz',
                     kernel_table_pll_mode_mv={'1020': 880, '1224': 930}, thermal_protection='none in this firmware'),
        emulation=emulate(work),
        desk4=base['desk4'],
        limits=['The PLL lock bit, the PMIC and every register are a model in emulation. What the board does is unknown until it runs.',
                'Which PMIC selector drives the supply was not checked against the datasheet; both are required to be 1.00 V or more.',
                'The voltage needed at 1020 MHz is taken from the Android kernel table (880 mV in PLL mode); not measured on this chip.',
                'No thermal protection runs under Windows. Heat at 1020 MHz on four cores has not been measured.',
                'That Windows measures and shows the new frequency is expected, not verified.',
                *prev['limits']])
    files = dict(files)
    result['outputs'] = {k: hashlib.sha256(v).hexdigest() for k, v in sorted(files.items())}
    return result, files


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-ap-freq1020b-', dir='/var/tmp') as tmp, \
            contextlib.redirect_stdout(sys.stderr):
        result, files = build(Path(tmp))
    text = json.dumps(result, indent=2) + '\n'
    if args.verify:
        require(RECEIPT.is_file() and RECEIPT.read_text() == text, 'receipt.json differs')
        require(OUT.is_dir() and {p.name: p.read_bytes() for p in OUT.iterdir()} == files, 'output directory differs')
        print('OK: mem-top checks hold on this link; cpufreq.o the only addition; 15 cases emulated; raw %s' %
              result['link']['raw_sha256'][:16])
    elif args.write:
        require(not RECEIPT.exists() and not os.path.lexists(OUT), 'receipt.json or the output directory exists')
        OUT.mkdir()
        for name, data in files.items():
            (OUT / name).open('xb').write(data)
        RECEIPT.open('x').write(text)
        print('wrote', RECEIPT, 'and', OUT)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
