#!/usr/bin/python3 -B
"""Link the desktop firmware of ../shutdown-reset (four CPUs, board reset) plus memtop.c, and check it on the host.

Version 2 of ../mem-top. Version 1 released the range before the CPU publisher allocated its parking pages, which
then landed above the launcher's limit: one CPU on the board. Here the release is reached through
ld --wrap=efi_set_watchdog, at the call do_bootefi_exec() makes just before it starts the Boot Manager.
Added checks: the release runs exactly once and only from that call; nothing of ours is reached from
efi_init_obj_list or from the publisher; ../shutdown-reset's wrapper of nothing is disturbed.
memtop.c releases the usable part of the 225 MiB protected-RAM reservation to the OS, after testing every page
of it on the board. (text of version 1 follows) the reset registration
runs first, unchanged.

Checks added here, on the linked image:
  * link inputs are desk4's plus reset.o and memtop.o; symbols differ only by theirs
  * the wrapper is called only by efi_init_obj_list and calls only the reset registration, the range
    calculation, the page test and lmb_free; nothing of memtop.c is in the run-time image
  * ../shutdown-reset's ResetSystem emulation, unchanged, on this link
  * emulation of the real linked wrapper: good RAM (two RAM tops), a page that does not hold data,
    no reservation, and an allocator refusal

  build.py            print the receipt
  build.py --write    write receipt.json and the output directory (both must not exist)
  build.py --verify   rebuild and compare with both

Host only. No boot image is packed here; nothing runs on a device; no card is read or written.
"""
import argparse, contextlib, hashlib, importlib.util, json, os, re, struct, sys, tempfile
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent
SRDIR = TRIAD / 'shutdown-reset'
OUT = ROOT / 'build/windows-triad-r7/ap-desk4-memtop-2'
RECEIPT = HERE / 'receipt.json'
PINNED = {
    SRDIR / 'build.py': '14558898be5e09b41455ed791df852f7e243a3a13daa0669fef6bdb5ca0588e4',
    SRDIR / 'receipt.json': 'b5874bc6d3f40d7afcbf4c5af0d52b995cd0e8903831942b9a81d61afd5ee5e3',
    SRDIR / 'reset.c': '206c77e9efc8935d8e49420a14b359113daedc7edd0982a28cd105aea2a4ea76',
}
LIMIT, FLOOR, PRAM = 0xfd300000, 0xe0000000, 0x0e100000
OURS = {'__wrap_efi_set_watchdog', 'mocha_memtop_release', 'mocha_memtop_range', 'mocha_memtop_probe', 'mocha_memtop_state',
        'mocha_memtop_start', 'mocha_memtop_bad'}
LOCAL = {'pass', 'salt.0'}                      # may or may not survive inlining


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


sr = load('mocha_reset_build_for_memtop2', SRDIR / 'build.py')
d4, fw, ab, require = sr.d4, sr.fw, sr.ab, sr.require


def emulate(work, funcs):
    """Run the linked wrapper with RAM, or something that is not RAM, behind the reservation."""
    import handoff_check as hc
    board = hc.board
    symbols = board.syms(work / 'firmware.elf')
    gd_reads = sorted({int(m.group(1)) for i in funcs['mocha_memtop_release']
                       for m in [re.search(r'\[r9, #(\d+)\]', i[3])] if m})
    require(len(gd_reads) in (2, 4), f'global-data reads of the wrapper: {gd_reads}')
    wide = len(gd_reads) == 4                    # 64-bit phys_addr_t: low and high words
    off_top, off_pram = (gd_reads[0], gd_reads[2]) if wide else gd_reads
    cases = [
        ('RAM ends at 4 GiB', 0x00000000, PRAM, None, 0, 1),
        ('RAM ends at 0xfff00000', 0xfff00000, PRAM, None, 0, 1),
        ('one page does not hold data', 0x00000000, PRAM, 0xf8765000, 0, 3),
        ('no reservation', 0x00000000, 0, None, 0, 2),
        ('reservation starts above the limit', 0x00000000, 0x01000000, None, 0, 2),
        ('allocator refuses', 0x00000000, PRAM, None, -1, 4),
    ]
    out = {}
    for name, top, pram, bad, free_rc, want_state in cases:
        vm = hc.machine(work / 'firmware.bin', symbols)
        s = vm.s
        start = ((top or 1 << 32) - pram) if pram else 0
        if want_state != 2:
            vm.uc.mem_map(start, LIMIT - start)
        for off, value in ((off_top, top), (off_pram, pram)):
            vm.put(board.GD + off, value)
            if wide:
                vm.put(board.GD + off + 4, 0)
        for k in ('mocha_memtop_state', 'mocha_memtop_start', 'mocha_memtop_bad'):
            vm.put(s[k], 0)                      # .bss: in the raw image it overlaps .rel.dyn; cleared on the board
        seen = dict(real=0, flush=[], inval=[], free=[], order=[])

        def real(timeout, *_):
            seen['real'] += 1
            seen['order'].append(('watchdog', timeout, len(seen['flush']), len(seen['free'])))
            return 0

        def flush(a, b, *_):
            seen['flush'].append((a, b))
            if bad is not None and len(seen['flush']) == 2:
                vm.put(bad, 0xffffffff)          # what a page that is not RAM would give back
            return 0

        def inval(a, b, *_):
            seen['inval'].append((a, b))
            return 0

        def free(a, b, c, *_):
            seen['free'].append((a, b, c))
            return free_rc
        vm.intercept('efi_set_watchdog', real)
        vm.intercept('flush_dcache_range', flush)
        vm.intercept('invalidate_dcache_range', inval)
        vm.intercept('lmb_free', free)
        require(vm.run(s['__wrap_efi_set_watchdog'], count=40_000_000) == 0, name + ': return value')
        done = (len(seen['flush']), len(seen['free']))
        # a second call (the boot service, ExitBootServices) must not test or release again
        require(vm.run(s['__wrap_efi_set_watchdog'], count=40_000_000) == 0 and seen['real'] == 2 and
                (len(seen['flush']), len(seen['free'])) == done and
                [o[2:] for o in seen['order']] == [done, done], name + ': not once, or after the real call')
        seen['real'] = 1
        state, first, badpage = (vm.get(s[k]) for k in ('mocha_memtop_state', 'mocha_memtop_start',
                                                        'mocha_memtop_bad'))
        require(seen['real'] == 1 and state == want_state, f'{name}: state {state}, real {seen["real"]}')
        if want_state == 2:
            require(not seen['free'] and not seen['flush'] and first == 0,
                    f'{name}: touched something: {seen} {first:#x}')
        else:
            span = (start, LIMIT)
            require(first == start and seen['flush'][0] == span and seen['flush'] == seen['inval'], name + ': range')
            if want_state == 3:
                require(badpage == bad and not seen['free'] and len(seen['flush']) == 2, name + ': bad page')
            else:
                require(badpage == 0 and len(seen['flush']) == 2 and
                        seen['free'] == [(start, LIMIT - start, 0)], f'{name}: {seen["free"]}')
                # the pages really were written and read back: last pattern is in place
                for a in (start, start + 0x1000, LIMIT - 0x1000):
                    require(vm.get(a) == a ^ 0xa5e83c16 and vm.get(a + 0xffc) == (~(a ^ 0xa5e83c16)) & 0xffffffff,
                            name + ': pattern')
        out[name] = dict(ram_top=hex(top), reservation=hex(pram), state=state,
                         tested=[hex(start), hex(LIMIT)] if want_state != 2 else None,
                         first_bad_page=hex(badpage) if badpage else None,
                         released=[[hex(a), hex(b)] for a, b, _ in seen['free']] if want_state == 1 else [])
    return dict(global_data_offsets=dict(ram_top=off_top, pram_size=off_pram, phys_addr_bits=64 if wide else 32),
                cases=out)


def build(work):
    reset_o, mem_o = work / 'reset.o', work / 'memtop.o'
    fw.compile_object('common/.main.o.cmd', SRDIR / 'reset.c', reset_o, ('-Werror',))
    fw.compile_object('common/.main.o.cmd', HERE / 'memtop.c', mem_o, ('-Werror',))
    link, seen = fw.link, {}

    def with_ours(w, inputs, name, extra_wrap):
        if name == 'desk4':
            seen['base'] = list(inputs)
            inputs = [*inputs[:-2], str(reset_o), str(mem_o), *inputs[-2:]]
            seen['inputs'] = list(inputs)
            extra_wrap = (*extra_wrap, 'efi_set_watchdog')
        return link(w, inputs, name, extra_wrap)
    fw.link = with_ours
    try:
        base, files = d4.build(work)
    finally:
        fw.link = link
    require(seen and [x for x in seen['inputs'] if x not in seen['base']] == [str(reset_o), str(mem_o)],
            'link inputs')
    want = json.loads((sr.D4DIR / 'receipt.json').read_text())
    prev = json.loads((SRDIR / 'receipt.json').read_text())
    same = ('pinned_inputs', 'baseline', 'launcher', 'call', 'physical_block_guards',
            'publisher_replay', 'device_tree', 'limits')
    base = json.loads(json.dumps(base))
    require(all(base[k] == want[k] for k in same), 'a desk4 check result differs from desk4\'s receipt: ' +
            str([k for k in same if base[k] != want[k]]))
    moved = sorted(k for k in want['linked_checks'] if base['linked_checks'][k] != want['linked_checks'][k])
    require(not set(moved) & set(d4.w4.LINKED_SAME), f'linked checks: {moved}')
    raw, nm = files['firmware.bin'], files['firmware.nm'].decode()
    old_nm = (ROOT / 'build/windows-triad-r7/ap-desk4-reset-1/firmware.nm').read_text()

    def table(text):
        return {f[2]: (int(f[0], 16), f[1]) for f in (line.split() for line in text.splitlines()) if len(f) == 3}
    a, b = table(old_nm), table(nm)
    gained = set(b) - set(a)
    require(OURS <= gained <= OURS | LOCAL and not set(a) - set(b), f'symbols: {set(a) ^ set(b)}')
    lo, hi = b['__efi_runtime_start'][0], b['__efi_runtime_stop'][0]
    require(not any(lo <= b[k][0] < hi for k in gained), 'memtop.c reached the run-time image')
    require(lo <= b['efi_reset_system'][0] < hi and lo <= b['mocha_reset_pmc'][0] < hi and
            b['efi_reset_system'][1] == 'T' and b['efi_reset_system_init'][1] == 'T', 'reset placement')
    funcs = ab.objdump_functions(work / 'firmware.elf')
    wrap_calls = sorted(set(d4.callees(funcs, 'mocha_memtop_release')))
    wd_callers = ab.callers_of(funcs, '__wrap_efi_set_watchdog')
    ours = {'__wrap_efi_set_watchdog', 'mocha_memtop_release', 'mocha_memtop_probe', 'mocha_memtop_range', 'pass'}
    early = set()
    for f in ('efi_init_obj_list', 'winprobe_install_acpi', 'start_windows', '__wrap_main_loop'):
        early |= set(d4.callees(funcs, f)) & ours
    require(wrap_calls == ['lmb_free', 'mocha_memtop_probe', 'mocha_memtop_range'] and
            sorted(set(d4.callees(funcs, '__wrap_efi_set_watchdog'))) == ['efi_set_watchdog', 'mocha_memtop_release'] and
            'do_bootefi_exec' in wd_callers and not {'efi_init_obj_list', 'winprobe_install_acpi', 'start_windows'} & set(wd_callers) and
            ab.callers_of(funcs, 'mocha_memtop_release') == ['__wrap_efi_set_watchdog'] and
            ab.callers_of(funcs, 'efi_set_watchdog') == ['__wrap_efi_set_watchdog'] and not early and
            ab.callers_of(funcs, 'efi_reset_system_init') == ['efi_init_obj_list'] and
            d4.callees(funcs, 'efi_reset_system_init') == ['mocha_touch_add_mmio'], f'calls: {wrap_calls} {wd_callers} {early}')
    # in do_bootefi_exec the watchdog call comes before the image is started
    seq = [c for c in d4.callees(funcs, 'do_bootefi_exec') if c in ('__wrap_efi_set_watchdog', 'efi_start_image')]
    require(seq[:2] == ['__wrap_efi_set_watchdog', 'efi_start_image'], f'do_bootefi_exec order: {seq}')
    probe_calls = sorted(set(d4.callees(funcs, 'mocha_memtop_probe')) |
                         (set(d4.callees(funcs, 'pass')) if 'pass' in funcs else set()))
    require(set(probe_calls) - {'pass'} == {'flush_dcache_range', 'invalidate_dcache_range'} and
            not d4.callees(funcs, 'mocha_memtop_range'), f'probe calls: {probe_calls}')
    for f in ('__wrap_efi_set_watchdog', 'mocha_memtop_release', 'mocha_memtop_probe', 'mocha_memtop_range'):
        ops = [i[2] for i in funcs[f]]
        require(not any(re.fullmatch(r'svc|smc|hvc|mcr|mrc', o) for o in ops), f'{f}: {ops}')
    start = b['_start'][0]
    rel = raw[b['__efi_runtime_rel_start'][0] - start:b['__efi_runtime_rel_stop'][0] - start]
    fix = 0
    for off, info in struct.iter_unpack('<II', rel):
        require(info & 0xff == 23 and lo <= off <= hi - 4, 'run-time relocation')
        fix += lo <= struct.unpack_from('<I', raw, off - start)[0] < hi
    require(fix == prev['reset']['runtime_relocations']['fixups'] <= sr.FIXUP_LIMIT, f'{fix} run-time fixups')
    reset_emu = json.loads(json.dumps(sr.emulate(work, b)))
    require(reset_emu == prev['emulation'], 'ResetSystem emulation differs from ../shutdown-reset\'s receipt')
    result = dict(
        schema='mocha-ap-desk4-memtop-link/2',
        status='Host link, replay and emulation only. No boot image was packed by this script; nothing ran on a '
               'device; no card was read or written.',
        sources={str(p.relative_to(ROOT)): sha(p) for p in (HERE / 'build.py', HERE / 'memtop.c')},
        pinned={str(p.relative_to(ROOT)): sha(p) for p in PINNED},
        baseline=dict(receipt=str((SRDIR / 'receipt.json').relative_to(ROOT)), raw_sha256=prev['link']['raw_sha256'],
                      note='the link inside image b9475682..., which ran on the board on 2026-12-21',
                      desk4_checks_equal_to_its_receipt=list(same), linked_checks_moved=moved),
        link=dict(inputs=len(seen['inputs']), added=['reset.o', 'memtop.o'], wrapped=['efi_set_watchdog'],
                  reset_object_sha256=sha(reset_o), reset_object_same_as_baseline=sha(reset_o) ==
                  prev['link']['reset_object_sha256'], memtop_object_sha256=sha(mem_o),
                  raw_sha256=hashlib.sha256(raw).hexdigest(), raw_bytes=len(raw),
                  baseline_raw_bytes=prev['link']['raw_bytes'],
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest(), symbols_gained=sorted(gained), symbols_lost=[]),
        memtop=dict(limit=hex(LIMIT), floor=hex(FLOOR), expected_reservation=hex(PRAM),
                    expected_release_mib=(LIMIT - ((1 << 32) - PRAM)) >> 20,
                    wrapper=dict(calls=wrap_calls, callers=wd_callers, runs='once, at the first efi_set_watchdog(): do_bootefi_exec, before efi_start_image',
                                 reached_from_start_up_or_the_publisher=False,
                                 parking_pages='allocated before the release, as in the image that ran with four CPUs (limit 0xf1f00000)'), probe_calls=probe_calls,
                    in_runtime_image=False, runtime_fixups=fix,
                    instructions={f: len(funcs[f]) for f in ('mocha_memtop_release', 'mocha_memtop_probe',
                                                             'mocha_memtop_range')}),
        emulation=dict(memtop=emulate(work, funcs), reset_equal_to_baseline_receipt=True),
        desk4=dict(symbols=base['symbols'], desktop_layout=base['desktop_layout']),
        limits=['EFI\'s allocator is not run on the host. That the parking pages stay below 0xf1f00000 follows from the order '
                '(allocated before the release); it is checked on the board by the WINPROBE lines and the CPU count.',
                'The Boot Manager image is loaded before the release, so it sits below the old top of RAM.',
                'The page test runs in emulation against host memory. Whether the board\'s pages behind the '
                'reservation hold data is decided on the board at every start; it has not run there yet.',
                'The limit 0xfd300000 is where Android\'s kernel memory ends on this tablet (read on 2026-12-21). '
                'Nothing here shows that Windows may use that range; the test covers only that it stores data at start-up.',
                'If the test or the allocator refuses, the memory map is as before and nothing shows it but the '
                'unchanged memory size in Windows.',
                'U-Boot itself may now place later allocations in the released range.',
                *prev['limits']])
    files = dict(files)
    result['outputs'] = {k: hashlib.sha256(v).hexdigest() for k, v in sorted(files.items())}
    return result, files


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-ap-memtop2-', dir='/var/tmp') as tmp, \
            contextlib.redirect_stdout(sys.stderr):
        result, files = build(Path(tmp))
    text = json.dumps(result, indent=2) + '\n'
    if args.verify:
        require(RECEIPT.is_file() and RECEIPT.read_text() == text, 'receipt.json differs')
        require(OUT.is_dir() and {p.name: p.read_bytes() for p in OUT.iterdir()} == files, 'output directory differs')
        print('OK: desk4 checks as its receipt; reset.o and memtop.o the only additions; both emulated; raw %s' %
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
