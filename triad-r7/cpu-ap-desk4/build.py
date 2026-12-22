#!/usr/bin/python3 -B
"""Offline link of the four-CPU firmware that starts the Windows installed on the TF card. Never packs an
image; nothing here runs on a device and nothing here reads or writes a card.

Baseline: ../cpu-ap-win4 (image d449f710..., ran on the board on 2026-12-21 16:45: four logical CPUs
scheduled in the RAM PE). Its build() runs first, without the mutations, and must equal its receipt. The
candidate is that link with only the launcher side replaced by the one of the R6 desktop firmware
(c56fa2f6..., the firmware the installed Windows has been started with since 2026-11-29):

  removed   diagnostic.o, blkmap.o, blkmap_helper.o, media.o   (RAM disk launcher and its 256 MiB section)
  added     windows.o    the R6 launcher source, unchanged: /EFI/BOOT/BOOTARM.EFI on partition 1 of the card
            boot_logo.o  the R6 boot logo, unchanged (wraps do_bootefi_exec)
  replaced  sd-windows.o the PE link renamed this object's main loop away; here it is the pinned object
                         itself, as in R6: its main loop checks the card and calls start_windows()

Everything else is ../cpu-ap-win4's: the call, trampoline, power-on of CPU1-3, resident code v1, witness
gate v1, the publisher (CSRT instead of GTDT, MADT header field = GICC base), ap-retain.c, the device tree.

Not carried over from R6: its ACPI publisher. So the namespace is the PE one: CPU0-3 (witnessed ones),
SDC3, MTCH, AUD0 and the GK20A resource node (MOCH0016). R6's SDC1/WFN1/WFN2 (on-board Wi-Fi SDIO) nodes and
its WLAN power sequence are absent.

Checks: link inputs against ../cpu-ap-win4's; ../cpu-ap-board's linked checks on both; ../cpu-ap-win4's
publisher replay on both links, result and every published table must be byte-identical; launcher call
chain against the one recorded for R6; physical block guards.
--write creates receipt.json and the output directory once; --verify compares a fresh run with them.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent
W4DIR = TRIAD / 'cpu-ap-win4'
STORE = ROOT / 'build/mocha15035-storage'
ROUTE = STORE / 'wp-native-candidate/src'
LOGO = STORE / 'pio-1m/boot-logo'
R6 = ROOT / 'build/windows-touch-15035-0.2.1.0-r6/desktop'
OUT = ROOT / 'build/windows-triad-r7/ap-desk4-halext-1'
RECEIPT = HERE / 'receipt.json'

PINNED = {
    W4DIR / 'build.py': '24e3a5f8d7e16bda6d787422a59a566176c64bcfe08711774edfa93516dacfea',
    W4DIR / 'receipt.json': '9061bb03793c335e9d427cad55dc8e718196929c53f26b25e9f2ae8bebbfb4d6',
    ROUTE / 'windows.c': '6c080b8864f9ccb1097077bfb8a8c9bb7e169e3b0be980ada03707b9d9b12d3b',
    ROUTE / 'mocha_sd_path.h': '6f71a04776fa5542320575887a273feb14af0153a717cd249443a5209be527a2',
    ROUTE / 'card.c': '704f13d10e7c37080244dcffd652652adab3e27ab51974adfbce57dc399ba711',
    STORE / 'objects/sd-windows.o': 'd42749576ca27bc5861a466dd99a7018a5d1c2eb9bd8be951dd03b4ab9a359b0',
    LOGO / 'boot_logo.c': '86947f875aebc4ae11c227914b4b77be616e56bdf0bc8820d12cd268b7e3e636',
    LOGO / 'boot_logo.h': '354256f2d7f863e5e90f7e9017a01d4b4edb9843ba5d1543eebdd5cfdb142828',
    R6 / 'verification.json': '86d5e6067f8d5787920d02b7e2cbe2a94e6bf411634acd98c493aed8da505845',
    R6 / 'mocha-tf-r6.img': 'c56fa2f65b9c1478d840f90a4bb10f1b0240c88857c381c0bfdfe4e0a8d9947c',
    TRIAD / 'EXPERIMENT-HOLDS.md': 'e0f0b2567e7ac744abc382cc20c817c542fdb85f7905388c16ad4815b6011380',
}
for _path, _digest in PINNED.items():
    if hashlib.sha256(_path.read_bytes()).hexdigest() != _digest:
        raise SystemExit(f'FAIL: pinned file changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


w4 = load('mocha_ap_win4_build_for_desk4', W4DIR / 'build.py')
ab, fw, pfx, qr, ib = w4.ab, w4.fw, w4.pfx, w4.qr, w4.ib
require, sha = w4.require, w4.sha

PE_ONLY = ('diagnostic.o', 'blkmap.o', 'blkmap_helper.o', 'media.o')
PE_TEXT = b'Starting signed Windows diagnostics from'
SD_TEXT = (b'Starting Windows Boot Manager from %s %s\n\0', b'SD boot stopped: %s EFI=%08lx\n\0')
LIMITS = [
    'Host link, object, symbol and Unicorn checks only. No boot image was packed; nothing ran on a device; no '
    'card was read or written.',
    'On the board this would be an active AP-start experiment that starts the installed Windows with the '
    'witnessed cores in the MADT. Packing and any use need the owner\'s consent, each on its own.',
    'Without a GTDT, Windows 15035 has no clock unless HalExtTegra2.dll and its OSExtensionDatabase key are in '
    'the installed system. With the card as it is today this firmware is expected to stop at the Windows logo.',
    'The installed system has never run with more than one CPU. Its own drivers on the card (mochasd3.sys for '
    'the card itself, touch, audio, the Wi-Fi SDIO stack) have only been used on one CPU; the card is written '
    'by a running desktop, so a storage fault there can damage the system volume.',
    'The publisher is the PE one: no SDC1/WFN1/WFN2 nodes and no WLAN power sequence (R6 has them), and a '
    'GK20A resource node MOCH0016 that R6 does not publish. Windows will see those devices disappear/appear.',
    'The launcher objects are compiled here from R6\'s pinned sources; R6\'s own objects were not kept, so '
    'they are compared by call chain and text, not byte for byte.',
    'What ../cpu-ap-win4 did not show still is not shown: physical MPIDR per logical CPU, simultaneous '
    'execution, supply and temperature with four cores, more than one boot.',
]


def nm_of(elf):
    return fw.run([pfx + 'nm', '-n', '--defined-only', elf])


def callees(funcs, name):
    out = []
    for _, _, op, args in funcs[name]:
        m = re.search(r'<([A-Za-z_][\w.]*)>$', args)
        if op in ('bl', 'blx', 'b') and m and m[1] != name and m[1] not in out:
            out.append(m[1])
    return out


def win4(work):
    """../cpu-ap-win4's build() without the mutations; keeps its link and both publisher replays."""
    kept = {'replays': []}
    cand, rep = w4.candidate, w4.replay

    def keep_candidate(w, control_inputs, wrappers, img, texts, tag, *a):
        out = cand(w, control_inputs, wrappers, img, texts, tag, *a)
        if tag == 'win4':
            kept.update(inputs=list(out[3]), sym=out[4], wrappers=tuple(wrappers), img=img)
        return out

    def keep_replay(folder, nm, dt, img, one, cases, field):
        out = rep(folder, nm, dt, img, one, cases, field)
        kept['replays'].append((Path(folder), dict(dt=dt, cases=cases, field=field), out))
        return out

    w4.candidate, w4.replay = keep_candidate, keep_replay
    try:
        result, files = w4.build(work, mutate=False)
    finally:
        w4.candidate, w4.replay = cand, rep
    want = json.loads((W4DIR / 'receipt.json').read_text())
    require(json.loads(json.dumps(result)) == {k: v for k, v in want.items() if k != 'mutations'},
            '../cpu-ap-win4 does not reproduce its receipt')
    require('inputs' in kept and len(kept['replays']) == 2 and kept['replays'][1][0] == work,
            '../cpu-ap-win4 link or replay calls changed')
    return want, kept


def build(work):
    want4, kept = win4(work)
    require(sha(work / 'firmware.bin') == want4['link']['raw_sha256'], 'work link is not the win4 raw link')
    base_inputs, wrappers, img = kept['inputs'], kept['wrappers'], kept['img']
    _, replay_args, (rep_a, seen_a) = kept['replays'][1]
    dt, cases, field = replay_args['dt'], replay_args['cases'], replay_args['field']
    base_nm = nm_of(work / 'firmware.elf')
    base_linked, _ = ab.linked_checks(work, img, work / 'control.elf')
    side = work / 'win4-side'
    side.mkdir()
    for name in ('firmware.bin', 'firmware.elf'):
        (work / name).replace(side / name)

    # ---- the launcher side of R6, from its pinned sources, compiled as windows-desktop/touch-board does ----
    fw.compile_object('common/.main.o.cmd', ROUTE / 'windows.c', work / 'windows.o')
    sys.path.insert(0, str(LOGO))
    from prepare_pixels import prepare
    prepare(work / 'boot_logo_pixels.h')
    fw.compile_object('common/.main.o.cmd', LOGO / 'boot_logo.c', work / 'boot_logo.o',
                      ('-I' + str(work), '-DMOCHA_WRAP_WINDOWS_DISPATCH', '-Werror'))
    inputs = list(base_inputs)
    at = inputs.index(str(work / 'diagnostic.o'))
    require(inputs[at:at + 4] == [str(work / n) for n in PE_ONLY], 'RAM launcher objects are not where expected')
    inputs[at:at + 4] = [str(work / 'windows.o'), str(work / 'boot_logo.o')]
    renamed, card = str(work / 'sd-windows.o'), str(fw.OBJECTS / 'sd-windows.o')
    require(inputs.count(renamed) == 1 and card not in inputs, 'card policy object')
    inputs[inputs.index(renamed)] = card
    desk_wrappers = (*wrappers, 'do_bootefi_exec')
    removed = [x for x in base_inputs if x not in inputs]
    added = [x for x in inputs if x not in base_inputs]
    require(sorted(Path(x).name for x in removed) == sorted((*PE_ONLY, 'sd-windows.o')) and
            sorted(Path(x).name for x in added) == ['boot_logo.o', 'sd-windows.o', 'windows.o'] and
            [x for x in inputs if x in base_inputs] == [x for x in base_inputs if x in inputs] and
            len(inputs) == len(base_inputs) - 2, 'link inputs differ from win4 by more than the launcher side')

    sym = fw.link(work, inputs, 'desk4', desk_wrappers)
    for suffix in ('.elf', '.bin'):
        (work / ('desk4' + suffix)).replace(work / ('firmware' + suffix))
    raw = (work / 'firmware.bin').read_bytes()
    nm = nm_of(work / 'firmware.elf')

    # ---- symbols: nothing of the AP side or the publisher is lost ----
    def names(text):
        return [f[2] for f in (line.split() for line in text.splitlines()) if len(f) == 3]
    a, b = names(base_nm), names(nm)
    lost = sorted(set(a) - set(b))
    gained = sorted(set(b) - set(a))
    # A lost symbol must come from a removed object, or be library code only the RAM launcher reached
    # (the link discards unreferenced sections). Nothing the AP objects define may be lost.
    def defined(obj):
        return {f[2] for f in (line.split() for line in fw.run([pfx + 'nm', '--defined-only', obj]).splitlines())
                if len(f) == 3}
    ap_objects = [x for x in inputs if re.search(r'ap-(publisher|early)-win4[.]o$', x)]
    require(len(ap_objects) == 2, 'AP objects in the link')
    ap_names = set().union(*(defined(x) for x in ap_objects))
    removed_names = set().union(*(defined(x) for x in removed))
    require('diagnostic_media' in lost and not set(lost) & ap_names and
            {'winprobe_install_acpi', 'mab_smc', 'mach_cpu_init'} <= ap_names | set(b),
            f'symbols lost: {lost}')
    lost_elsewhere = sorted(set(lost) - removed_names)
    require({'start_windows', '__wrap_do_bootefi_exec', 'mocha_boot_logo_begin', 'mocha_boot_logo_end'} <= set(gained),
            f'launcher symbols missing: {gained}')

    # ---- ../cpu-ap-board's whole-image checks ----
    linked, one = ab.linked_checks(work, img, work / 'control.elf')
    require(all(linked[k] == base_linked[k] for k in w4.LINKED_SAME), 'linked checks differ from the win4 link')
    funcs = ab.objdump_functions(work / 'firmware.elf')
    smc_ops = [i for i in funcs['mab_smc'] if i[2] == 'smc']
    require(len(smc_ops) == 1, 'call instructions')

    # ---- launcher call chain, against the one recorded for R6 ----
    r6 = json.loads((R6 / 'verification.json').read_text())
    edges = r6['boot']['linked_call_edges']
    chain = dict(
        do_bootefi_exec_callers=ab.callers_of(funcs, 'do_bootefi_exec'),
        wrap_do_bootefi_exec_callers=ab.callers_of(funcs, '__wrap_do_bootefi_exec'),
        start_windows_callers=ab.callers_of(funcs, 'start_windows'),
        main_loop_callers=ab.callers_of(funcs, '__wrap_main_loop'),
        start_windows=[c for c in callees(funcs, 'start_windows') if c in edges['start_windows']],
        wrap_do_bootefi_exec=[c for c in callees(funcs, '__wrap_do_bootefi_exec')
                              if c in edges['__wrap_do_bootefi_exec']])
    require(chain['do_bootefi_exec_callers'] == ['__wrap_do_bootefi_exec'] and
            'start_windows' in chain['wrap_do_bootefi_exec_callers'] and
            chain['start_windows_callers'] == ['__wrap_main_loop'] and
            chain['start_windows'] == edges['start_windows'] and
            chain['wrap_do_bootefi_exec'] == edges['__wrap_do_bootefi_exec'], f'launcher call chain: {chain}')
    require(all(raw.count(x) == 1 for x in SD_TEXT) and PE_TEXT not in raw and
            not any(x in raw for x in w4.OBSERVER_TEXT), 'launcher text')
    guards = {}
    for name in ('__wrap_blk_dwrite', '__wrap_blk_derase'):
        off = sym[name] - sym['_start']
        guards[name] = raw[off:off + 8].hex()
        require(raw[off:off + 8] == bytes.fromhex('0000a0e31eff2fe1'), 'physical block guard differs')

    # ---- publisher replay: same result, every published table byte-identical to win4's ----
    # The replay tools expect the RAM disk hole of the PE links. This link has none: for the replay only, two
    # names mark an empty hole at the end of the image. They are not in the firmware or in firmware.nm.
    replay_nm = nm + ''.join('%08x D %s\n' % (sym['_end'], n) for n in ('diagnostic_media', 'diagnostic_media_end'))
    rep_b, seen_b = w4.replay(work, replay_nm, dt, img, one, cases, field)
    require(json.loads(json.dumps(rep_b)) == json.loads(json.dumps(rep_a)),
            'the publisher replay differs from win4\'s')
    require(len(seen_a) == len(seen_b) and len(seen_b) > 0, 'publications')
    for x, y in zip(seen_a, seen_b):
        require(x['cpus'] == y['cpus'] and x['offsets'] == y['offsets'] and x['tables'] == y['tables'] and
                x['dsdt'] == y['dsdt'] and x['rsdp'][:16] == y['rsdp'][:16], 'a published table differs from win4\'s')
    four = [s for s in seen_b if len(s['cpus']) == 4][0]
    roots = sorted({b' '.join(t[:4] for t in s['tables']).decode() for s in seen_b})
    require(roots == ['FACP APIC CSRT SSDT'], f'root tables {roots}')

    # ---- bounds as windows-desktop/touch-board packs a desktop image (the image itself is not kept) ----
    image, suffix = fw.package_parts(fw.DESKTOP, work / 'firmware.bin', sym, dt, 'desktop')
    require(not suffix and image[:8] == b'ANDROID!', 'desktop layout')
    keep = ('_start', '_end', '__wrap_main_loop', 'start_windows', '__wrap_do_bootefi_exec', 'do_bootefi_exec',
            'winprobe_install_acpi', 'winprobe_remove_acpi', 'mach_cpu_init', 'mab_smc', qr.RECORD, ib.TRAMP_SYMBOL,
            'csrt_body', 'cpu_aml', 'cpu_extra_aml', 'winprobe_early_stack_top')
    result = dict(
        schema='mocha-ap-desk4-halext-link/1',
        status='Host link and replay only. No boot image was packed by this script; nothing ran on a device; '
               'no card was read or written.',
        sources={str((HERE / 'build.py').relative_to(ROOT)): sha(HERE / 'build.py')},
        pinned_inputs={str(p.relative_to(ROOT)): d for p, d in sorted(PINNED.items(), key=lambda x: str(x[0]))},
        baseline=dict(receipt=str((W4DIR / 'receipt.json').relative_to(ROOT)), reproduced_without_mutations=True,
                      raw_sha256=want4['link']['raw_sha256'],
                      note='the link inside image d449f710..., which ran on the board at 16:45 on 2026-12-21'),
        link=dict(inputs=len(inputs), baseline_inputs=len(base_inputs),
                  removed=sorted(Path(x).name for x in removed),
                  added=['windows.o', 'boot_logo.o', 'sd-windows.o (the pinned object, main loop not renamed)'],
                  wrappers_added=['do_bootefi_exec'],
                  windows_object_sha256=sha(work / 'windows.o'), boot_logo_object_sha256=sha(work / 'boot_logo.o'),
                  card_object_sha256=sha(fw.OBJECTS / 'sd-windows.o'),
                  raw_sha256=hashlib.sha256(raw).hexdigest(), raw_bytes=len(raw),
                  map_sha256=hashlib.sha256(nm.encode()).hexdigest(),
                  symbols_lost=lost, symbols_lost_not_defined_by_a_removed_object=lost_elsewhere,
                  symbols_gained=gained),
        linked_checks=linked, same_as_win4=list(w4.LINKED_SAME),
        launcher=dict(chain, r6_recorded=dict(start_windows=edges['start_windows'],
                                              wrap_do_bootefi_exec=edges['__wrap_do_bootefi_exec']),
                      sd_text_once=True, ram_launcher_text_absent=True, observer_text_absent=True),
        call=dict(smc_instructions_in_mab_smc=len(smc_ops)),
        physical_block_guards=guards,
        publisher_replay=dict(equal_to_win4=True, publications=len(seen_b), every_table_byte_identical_to_win4=True,
                              root=roots[0].split(), gtdt_reachable_from_root=False,
                              four_cpu_sample=dict(cpus=four['cpus'],
                                                   madt_sha256=hashlib.sha256(four['tables'][1]).hexdigest(),
                                                   csrt_sha256=hashlib.sha256(four['tables'][2]).hexdigest(),
                                                   dsdt_sha256=hashlib.sha256(four['dsdt']).hexdigest()),
                              sha256=hashlib.sha256(json.dumps(json.loads(json.dumps(rep_b)),
                                                               sort_keys=True).encode()).hexdigest()),
        device_tree=dict(sha256=sha(dt), bytes=dt.stat().st_size, same_as_r6=sha(dt) == r6['dtb_sha256']),
        desktop_layout=dict(image_bytes_if_packed=len(image), r6_image_bytes=r6['size_bytes'],
                            header_from=str(fw.DESKTOP.relative_to(ROOT)), note='bounds checked; image not written'),
        symbols={k: hex(sym[k]) for k in keep},
        limits=LIMITS)
    files = {'firmware.bin': raw, 'firmware.nm': nm.encode(), 'board-touch.dtb': dt.read_bytes()}
    result['outputs'] = {k: hashlib.sha256(v).hexdigest() for k, v in sorted(files.items())}
    return result, files


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--verify', action='store_true')
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(prefix='mocha-ap-desk4-', dir='/var/tmp') as tmp, \
            contextlib.redirect_stdout(sys.stderr):           # the firmware helpers print progress
        result, files = build(Path(tmp))
    text = json.dumps(result, indent=2) + '\n'
    if args.verify:
        require(RECEIPT.is_file() and RECEIPT.read_text() == text, 'receipt.json differs')
        require(OUT.is_dir() and {p.name: p.read_bytes() for p in OUT.iterdir()} == files, 'output directory differs')
        print('OK: win4 reproduced; %d publications byte-identical to win4; launcher chain as R6; raw %s' %
              (result['publisher_replay']['publications'], result['link']['raw_sha256'][:16]))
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
