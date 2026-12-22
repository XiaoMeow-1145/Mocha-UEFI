#!/usr/bin/python3 -B
"""Link the four-CPU desktop firmware of ../cpu-ap-desk4 plus reset.c, and check the result on the host.

reset.c gives the firmware a ResetSystem run-time service that resets the board (PMC MAIN_RST). Nothing else
changes: ../cpu-ap-desk4/build.py runs as it is, with one more object in its last link.

Checks added here, on the linked image:
  * the only link input added to desk4's is reset.o; symbols differ only by reset.c's
  * efi_reset_system is the strong one, inside the run-time image; it has no call and no branch out of itself
  * the run-time relocation targets still fit the board's SetVirtualAddressMap table (128)
  * emulation of the real linked code: registration at boot, ExitBootServices detach, the board's
    SetVirtualAddressMap with and without the PMC page, then ResetSystem of every type from the virtual
    alias with the physical image unmapped: which instructions run, which memory is read and written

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
D4DIR = TRIAD / 'cpu-ap-desk4'
OUT = ROOT / 'build/windows-triad-r7/ap-desk4-reset-1'
RECEIPT = HERE / 'receipt.json'
PINNED = {
    D4DIR / 'build.py': '1f7326c68154e3de538a6ca1fe64128568618db3213e29d54dc5018b98f932dc',
    D4DIR / 'receipt.json': '4b75059abb8eea0c434c479959d03e6618fc42d4541b5495a77592fc4e444b2a',
    ROOT / 'touch-efi/overlay/mocha_touch_map.c': None,
    ROOT / 'windows-desktop/touch-board/handoff_check.py': None,
}
PMC, CNTRL, SCRATCH0, SPAN = 0x7000e400, 0x00, 0x50, 0x54
FIXUP_LIMIT = 128


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


for _p, _d in PINNED.items():
    if _d and sha(_p) != _d:
        raise SystemExit(f'FAIL: pinned file changed: {_p}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


d4 = load('mocha_ap_desk4_build_for_reset', D4DIR / 'build.py')
fw, ab, pfx, require = d4.fw, d4.ab, d4.pfx, d4.require


def emulate(work, nm_rows):
    """Run the linked code as Windows would reach it. Returns what was seen."""
    import handoff_check as hc                       # windows-desktop/touch-board, on sys.path through fw
    from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE, UC_HOOK_MEM_UNMAPPED
    board = hc.board
    symbols = board.syms(work / 'firmware.elf')
    desc = struct.Struct('<IIQQQQ')
    out = {}
    for case in ('pmc page mapped', 'pmc page missing'):
        vm = hc.machine(work / 'firmware.bin', symbols)
        s = vm.s
        for name in ('__efi_entry_check', '__efi_exit_check', 'puts', 'printf', 'mocha_touch_platform_init',
                     'mocha_touch_decoder_init', 'mocha_touch_decoder_evidence'):
            vm.intercept(name, lambda *_: 0)
        vm.intercept('mocha_touch_platform_stage', lambda *_: 17)
        vm.run(s['mocha_touch_init'])
        added = []
        vm.intercept('efi_add_memory_map', lambda r0, r1, r2, r3: added.append((r0, r1, r2, r3)) or 0)
        hw = s['mocha_touch_hw']
        pages = [(hw + 4, 0x60006358, 0x70, 0x41000000), (hw + 8, 0x6000d434, 4, 0x42000000),
                 (hw, 0x7000c700, 0x70, 0x43000000)]
        for slot, pa, length, _ in pages:
            vm.put(slot, pa)
            require(vm.run(s['mocha_touch_add_mmio'], (slot, length)) == 0, 'touch MMIO registration')
        slot = s['mocha_reset_pmc']
        require(vm.get(slot) == PMC, 'PMC slot is not the physical address before the map')
        n0 = len(added)
        require(vm.run(s['efi_reset_system_init']) == 0 and added[n0:] == [(PMC, 0, SPAN, 0)] and
                vm.get(slot) == PMC, f'registration: {added[n0:]}')
        pages.append((slot, PMC, SPAN, 0x44000000))
        rt, systab = s['efi_runtime_services'], s['systab']
        vm.run(s['efi_variables_boot_exit_notify'])
        vm.run(s['efi_runtime_detach'])
        require(vm.get(rt + 64) == s['efi_reset_system'] and
                vm.get(rt + 40) == s['winprobe_set_virtual_address_map'], 'detached run-time slots')
        old, alias = vm.base, 0xa1000000
        n = (s['__efi_runtime_stop'] - old + 4095) // 4096
        maps = [desc.pack(5, 0, old, alias, n, 1 << 63 | 8), desc.pack(6, 0, board.POOL, 0x30000000, 1, 1 << 63 | 8)]
        full = case == 'pmc page mapped'
        for _, pa, _, va in pages if full else pages[:-1]:
            maps.append(desc.pack(11, 0, pa & ~4095, va, 1, 1 << 63 | 1))
        vm.uc.mem_write(board.DESC, b''.join(maps))
        require(vm.run(vm.get(rt + 40), (len(maps) * desc.size, desc.size, 1, board.DESC)) == 0,
                'the board SetVirtualAddressMap failed')
        vm.uc.mem_map(alias, 4096 * n)
        vm.uc.mem_write(alias, bytes(vm.uc.mem_read(old, 4096 * n)))
        vm.uc.mem_unmap(old, vm.image_size)
        delta = alias - old
        rt = vm.get(systab + delta + 56)
        vm.crc(rt)
        target = vm.get(rt + 64)
        require(target == s['efi_reset_system'] + delta, 'ResetSystem slot after the map')
        slots = [vm.get(sl + delta) for sl, *_ in pages]
        want = [va + (pa & 4095) for _, pa, _, va in pages] if full else [0, 0, 0, 0]
        require(slots == want, f'rebased slots {[hex(x) for x in slots]}')
        size = symbols['efi_reset_system'][2]
        lo, hi = target, target + size
        runs = []
        if full:
            vm.uc.mem_map(0x44000000, 4096)
        for kind in range(4):                        # EFI cold, warm, shutdown, platform specific
            pcs, mem = [], []
            if full:
                vm.put(0x44000400 + SCRATCH0, 0xc0000102)
                vm.put(0x44000400 + CNTRL, 0x00000a00)

            def code(uc, pc, sz, _):
                pcs.append(pc)

            def access(uc, op, addr, sz, value, _):
                mem.append(('write' if op == UC_MEM_WRITE else 'read', addr, sz,
                            value if op == UC_MEM_WRITE else vm.get(addr)))
                if op == UC_MEM_WRITE and addr == 0x44000400 + CNTRL:
                    uc.emu_stop()                    # the board resets here
            h1 = vm.uc.hook_add(UC_HOOK_CODE, code)
            h2 = vm.uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, access)
            try:
                vm.run(target, (kind, 0, 0, 0), count=64)
                returned = True
            except ValueError:                       # Replay.run: did not return (stopped at the reset write)
                returned = False
            vm.uc.hook_del(h1)
            vm.uc.hook_del(h2)
            require(all(lo <= pc < hi for pc in pcs), 'ResetSystem left its own body')
            outside = [m for m in mem if not (0x44000400 <= m[1] < 0x44000400 + SPAN or
                                              alias <= m[1] < alias + 4096 * n)]
            require(not outside, f'ResetSystem touched other memory: {outside}')
            io = [(k, hex(a - 0x44000400), '%08x' % v) for k, a, _, v in mem if a >= 0x44000000 and a < 0x44001000]
            if full:
                require(not returned and io == [('read', '0x50', 'c0000102'), ('write', '0x50', '00000100'),
                                                ('read', '0x0', '00000a00'), ('write', '0x0', '00000a10')],
                        f'PMC sequence: {io}')
            else:
                require(returned and not io and len(pcs) <= 8, f'without the page: {io} {len(pcs)}')
            runs.append(dict(reset_type=kind, returned=returned, instructions=len(pcs), pmc=io))
        out[case] = dict(registered=[hex(PMC), SPAN], slots_after_map=[hex(x) for x in slots], resets=runs)
    out['pmc page missing']['note'] = ('the touch list is all-or-nothing: without the PMC page the three touch '
                                       'windows are dropped too. The memory map handed to Windows contains the page.')
    return out


def build(work):
    obj = work / 'reset.o'
    fw.compile_object('common/.main.o.cmd', HERE / 'reset.c', obj, ('-Werror',))
    link, seen = fw.link, {}

    def with_reset(w, inputs, name, extra_wrap):
        if name == 'desk4':
            seen['base'] = list(inputs)
            inputs = [*inputs[:-2], str(obj), *inputs[-2:]]
            seen['inputs'] = list(inputs)
        return link(w, inputs, name, extra_wrap)
    fw.link = with_reset
    try:
        base, files = d4.build(work)
    finally:
        fw.link = link
    require(seen and [x for x in seen['inputs'] if x not in seen['base']] == [str(obj)] and
            len(seen['inputs']) == len(seen['base']) + 1, 'link inputs')
    want = json.loads((D4DIR / 'receipt.json').read_text())
    same = ('pinned_inputs', 'baseline', 'launcher', 'call', 'physical_block_guards',
            'publisher_replay', 'device_tree', 'limits')
    base = json.loads(json.dumps(base))
    require(all(base[k] == want[k] for k in same), 'a desk4 check result differs from desk4\'s receipt: ' +
            str([k for k in same if base[k] != want[k]]))
    # addresses in linked_checks move with the link; the fields desk4 itself holds fixed must not
    moved = sorted(k for k in want['linked_checks'] if base['linked_checks'][k] != want['linked_checks'][k])
    require(not set(moved) & set(d4.w4.LINKED_SAME), f'linked checks: {moved}')
    raw, nm = files['firmware.bin'], files['firmware.nm'].decode()
    old_nm = (ROOT / 'build/windows-triad-r7/ap-desk4-halext-1/firmware.nm').read_text()

    def table(text):
        return {f[2]: (int(f[0], 16), f[1]) for f in (line.split() for line in text.splitlines()) if len(f) == 3}
    a, b = table(old_nm), table(nm)
    require(set(b) - set(a) == {'mocha_reset_pmc'} and not set(a) - set(b), f'symbols: {set(a) ^ set(b)}')
    require(a['efi_reset_system'][1] == 'W' and b['efi_reset_system'][1] == 'T' and
            a['efi_reset_system_init'][1] == 'W' and b['efi_reset_system_init'][1] == 'T', 'not the strong functions')
    lo, hi = b['__efi_runtime_start'][0], b['__efi_runtime_stop'][0]
    require(lo <= b['efi_reset_system'][0] < hi and lo <= b['mocha_reset_pmc'][0] < hi and
            not lo <= b['efi_reset_system_init'][0] < hi, 'placement')
    funcs = ab.objdump_functions(work / 'firmware.elf')
    body = funcs['efi_reset_system']
    words = [n for n, i in enumerate(body) if i[2] == '.word']
    body = body[:words[0] + 1]        # code and its one literal; the listing runs on into the next data
    require(len(words) > 0 and body[-2][2] == 'b', 'ResetSystem body shape')
    ops = [i[2] for i in body]
    require(not any(re.fullmatch(r'blx?|svc|smc|hvc|mcr|mrc', o) for o in ops), f'ResetSystem instructions: {ops}')
    init_calls = d4.callees(funcs, 'efi_reset_system_init')
    require(init_calls == ['mocha_touch_add_mmio'] and
            ab.callers_of(funcs, 'efi_reset_system_init') == ['efi_init_obj_list'], f'init calls: {init_calls}')
    # run-time relocation targets: the board's SetVirtualAddressMap keeps at most FIXUP_LIMIT of them
    start = b['_start'][0]
    rel = raw[b['__efi_runtime_rel_start'][0] - start:b['__efi_runtime_rel_stop'][0] - start]
    fix = 0
    for off, info in struct.iter_unpack('<II', rel):
        require(info & 0xff == 23 and lo <= off <= hi - 4, 'run-time relocation')
        value = struct.unpack_from('<I', raw, off - start)[0]
        fix += lo <= value < hi
    old_rel = (a['__efi_runtime_rel_stop'][0] - a['__efi_runtime_rel_start'][0]) // 8
    require(fix <= FIXUP_LIMIT, f'{fix} run-time fixups')
    emu = emulate(work, b)
    result = dict(
        schema='mocha-ap-desk4-reset-link/1',
        status='Host link, replay and emulation only. No boot image was packed by this script; nothing ran on a '
               'device; no card was read or written.',
        sources={str(p.relative_to(ROOT)): sha(p) for p in (HERE / 'build.py', HERE / 'reset.c')},
        pinned={str(p.relative_to(ROOT)): sha(p) for p in PINNED},
        baseline=dict(receipt=str((D4DIR / 'receipt.json').relative_to(ROOT)), raw_sha256=want['link']['raw_sha256'],
                      note='the link inside image 3e8f5c7e..., which ran on the board at 17:36 on 2026-12-21',
                      desk4_checks_equal_to_its_receipt=list(same),
                      linked_checks_fixed_fields_equal=list(d4.w4.LINKED_SAME), linked_checks_moved=moved),
        link=dict(inputs=len(seen['inputs']), added=['reset.o'], reset_object_sha256=sha(obj),
                  raw_sha256=hashlib.sha256(raw).hexdigest(), raw_bytes=len(raw),
                  baseline_raw_bytes=want['link']['raw_bytes'],
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest(), symbols_gained=['mocha_reset_pmc'],
                  symbols_lost=[]),
        reset=dict(efi_reset_system=hex(b['efi_reset_system'][0]), strong=True, in_runtime_image=True,
                   instructions=[' '.join(i[2:4]).strip() for i in body], calls=[],
                   efi_reset_system_init=dict(calls=init_calls, callers=['efi_init_obj_list']),
                   pmc_slot=hex(b['mocha_reset_pmc'][0]),
                   runtime_relocations=dict(entries=len(rel) // 8, baseline_entries=old_rel, fixups=fix,
                                            limit=FIXUP_LIMIT),
                   behaviour='every reset type, a shutdown too, is a whole-board reset (PMC MAIN_RST)'),
        emulation=emu,
        desk4=dict(symbols=base['symbols'], desktop_layout=base['desktop_layout']),
        limits=['Emulation is of the linked code with RAM in place of the PMC. That the board resets on MAIN_RST '
                'is taken from the Android kernel source and from U-Boot\'s own Tegra reset driver; it has not '
                'run from Windows on the board.',
                'A shutdown is a reset in this version: the tablet starts again and boots Android.',
                'After a Windows stop screen the tablet may now restart by itself instead of staying on the screen.',
                *want['limits']])
    files = dict(files)
    result['outputs'] = {k: hashlib.sha256(v).hexdigest() for k, v in sorted(files.items())}
    return result, files


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-ap-reset-', dir='/var/tmp') as tmp, \
            contextlib.redirect_stdout(sys.stderr):
        result, files = build(Path(tmp))
    text = json.dumps(result, indent=2) + '\n'
    if args.verify:
        require(RECEIPT.is_file() and RECEIPT.read_text() == text, 'receipt.json differs')
        require(OUT.is_dir() and {p.name: p.read_bytes() for p in OUT.iterdir()} == files, 'output directory differs')
        print('OK: desk4 checks as its receipt; reset.o the only addition; ResetSystem emulated; raw %s' %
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
