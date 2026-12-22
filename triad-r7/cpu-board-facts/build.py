#!/usr/bin/python3
"""Build or verify the read-only board-facts RAM PE image; host regular files only.

Same recipe as ../cpu-mp-field/build.py (which reproduces the December 7 field
image byte for byte), with one difference: the observer before the Windows
dispatch prints the 27 values of facts.c instead of the EFI MP query. Same
256 MiB RAM disk, same CPU0-only passive ACPI publisher, no AP component.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
_spec = importlib.util.spec_from_file_location('mocha_cpu_mp_field_build', HERE.parent / 'cpu-mp-field/build.py')
mp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mp)
fw, owner, identity = mp.fw, mp.owner, mp.identity
require, sha, run, pfx = mp.require, mp.sha, mp.run, mp.pfx

OUT = mp.R7 / 'ram-passive-board-facts-1'
NAME = 'mocha-triad-passive-board-facts-1.img'
FACTS, OBSERVER = HERE / 'facts.c', HERE / 'observe.h'
MP_BUILD_SHA = '9d45b0e58b1ba4656a10392e789d6d8fd7e6144ab1734d2c38adacdf1edf13c3'
FACTS_FLAGS = ('-march=armv7-a', '-marm', '-mabi=aapcs', '-mfloat-abi=soft', '-ffixed-r9', '-fno-pie',
               '-fno-pic', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-jump-tables',
               '-ffreestanding', '-Werror')
MARKERS = (b'reading 21 registers and 6 CPU values\n\0', b'begin schema=board-facts/1\n\0', b'end result=read sum=%08x\n\0',
           b'Mocha R7 | read only | Windows continues in 30 seconds\n\0')


def insert_observer(work, inputs):
    pristine = mp.LAUNCH.read_text()
    header = '#include <mmc.h>\n#endif'
    call = '\tvideo_sync_all();\n\tstatus = do_bootefi_exec(image, NULL);'
    require(pristine.count(header) == pristine.count(call) == 1, 'launcher insertion points changed')
    launcher = work / 'sd_diagnostic.c'
    launcher.write_text(pristine.replace(header, '#include <mmc.h>\n#include "observe.h"\n#endif')
                        .replace(call, call.replace('\n\tstatus', '\n\tmocha_show_facts();\n\tstatus')))
    link = list(inputs)
    obj = work / 'diagnostic-observer.o'
    fw.compile_object(mp.RECIPE, launcher, obj, ('-DMOCHA_SD_BOARD_PE', '-I' + str(HERE), '-Werror'))
    fw.replace(link, work / 'diagnostic.o', obj)
    facts = work / 'facts.o'
    fw.compile_object(mp.RECIPE, FACTS, facts, FACTS_FLAGS)
    require(not run([pfx + 'nm', '-u', facts]).strip(), 'facts.o depends on an external routine')
    require(run([pfx + 'nm', '--defined-only', '-g', facts]).split()[2::3] == ['mocha_board_facts'],
            'facts.o must export mocha_board_facts only')
    at = link.index(str(obj))
    link.insert(at + 1, str(facts))
    require(link[:at] == inputs[:at] and link[at + 2:] == inputs[at + 1:] and
            inputs[at] == str(work / 'diagnostic.o') and len(link) == len(inputs) + 1,
            'more than one replaced launcher and one added reader object')
    require(not any(re.search(r'(ap_entry|parking_v1|resident|tegra124_late|query)[.]o$', x) for x in link),
            'AP component or MP query in board link')
    return link, dict(control_launcher_object=sha(work / 'diagnostic.o'), staged_launcher=sha(launcher),
                      candidate_launcher_object=sha(obj), facts_object=sha(facts),
                      observer_header=sha(OBSERVER), facts_flags=list(FACTS_FLAGS))


def linked_checks(work, sym, parts):
    prefix, _ = parts

    def at(name, n):
        off = fw.PAGE + sym[name] - sym['_start']
        require(fw.PAGE <= off <= len(prefix) - n, 'symbol outside prefix: ' + name)
        return prefix[off:off + n]

    def dis(name):
        return run([pfx + 'objdump', '--disassemble=' + name, work / 'firmware.elf'])

    def calls(name):
        return [(int(a, 16), target) for a, target in re.findall(
            r'^\s*([\da-f]+):\s+[\da-f]+\s+bl\w*\s+[\da-f]+ <([^>]+)>', dis(name), re.M)]

    def sequence(name, expected):
        edges, out, idx = calls(name), [], 0
        for target in expected:
            while idx < len(edges) and edges[idx][1] != target:
                idx += 1
            require(idx < len(edges), 'missing linked ' + name + ' -> ' + target)
            out.append(dict(caller=name, pc=hex(edges[idx][0]), callee=target, target=hex(sym[target])))
            idx += 1
        return out

    require(not any(re.search(r'mocha_(ap_|smc|mp_)|parking_v1|cpu_extra_aml|^resident_|^mocha_late', k)
                    for k in sym) and all('__wrap_' + x in sym for x in fw.WRAP) and not {
                'legacy_card_main_loop', 'start_windows', 'start_checked_sd', 'probe_write'} & sym.keys(),
            'unexpected AP, MP query or physical-media entry')
    for name in ('__wrap_blk_dwrite', '__wrap_blk_derase'):
        require(at(name, 8) == bytes.fromhex('0000a0e31eff2fe1'), 'physical block guard differs')
    aml = (mp.BASE / 'dsdt-1cpu.aml').read_bytes()[36:]
    require(at('cpu_aml', len(aml)) == aml and all(x in prefix for x in MARKERS)
            and b'/EFI/BOOT/BOOTARM.EFI\0' in prefix and b'blkmap %d:1\0' in prefix,
            'CPU0 table, facts text or guarded boot path missing')
    chain = sequence('__wrap_main_loop', (*mp.SOURCE_CHAIN[:-1], 'video_sync_all', 'mocha_show_facts',
                                         mp.SOURCE_CHAIN[-1]))
    count = [target for _, target in calls('__wrap_main_loop')]
    require(count.count('mocha_show_facts') == count.count('do_bootefi_exec') == 1, 'ambiguous dispatch')
    # mdelay(30000) is inlined to udelay(30000000).
    chain += sequence('mocha_show_facts', ('puts', 'video_sync_all', 'mocha_board_facts', 'puts', 'printf',
                                           'video_sync_all', 'udelay'))
    require(not calls('mocha_board_facts'), 'reader makes a call')
    ops = re.findall(r'^\s*[\da-f]+:\s+[\da-f]{8}\s+(\w+)', dis('mocha_board_facts'), re.M)
    banned = {'mcr', 'mcrr', 'smc', 'hvc', 'svc', 'msr', 'cpsid', 'cpsie', 'wfi', 'wfe', 'sev', 'dsb', 'dmb',
              'isb', 'stm', 'push', 'strb', 'strh', 'strd', 'blx', 'bl'}
    require(ops and not banned & set(ops), f'reader uses {sorted(banned & set(ops))}')
    return chain, sorted(set(ops))


def build(work, out):
    pins = {**mp.PINS, **{p: owner.PINS[p] for p in (mp.BASE / 'passive-acpi.c', mp.BASE / 'board-touch.dtb',
                                                     mp.BASE / 'dsdt-1cpu.aml', owner.GUARD)}}
    for path, expected in pins.items():
        mp.pin(path, expected)
    mp.pin(HERE.parent / 'cpu-mp-field/build.py', MP_BUILD_SHA)
    media, reference = mp.read_json(mp.RECEIPT), mp.read_json(mp.CONTROL / 'verification.json')
    require(media['sha256'] == mp.PINS[mp.SOURCE] and media['gpt_sha256'] == mp.GPT_HASH
            and reference['raw_sha256'] == mp.RAW_HASH
            and reference['map_sha256'] == mp.PINS[mp.CONTROL / 'firmware.nm'], 'input receipts disagree')
    mp.regular(OBSERVER), mp.regular(FACTS)
    inputs, wrappers, dt, control = mp.prepare_control(work)
    link, objects = insert_observer(work, inputs)
    sym = fw.link(work, link, 'firmware', wrappers)
    (out / 'firmware.nm').write_text(run([pfx + 'nm', '-n', '--defined-only', work / 'firmware.elf']))
    raw = work / 'firmware.bin'
    parts = fw.package_parts(mp.BASE / 'firmware-prefix.bin', raw, sym, dt, 'winpe')
    chain, reader_ops = linked_checks(work, sym, parts)
    image_hash, layout = mp.read_back(out / NAME, control, parts, sym, dt)
    fields = work / 'field-acpi'
    fields.mkdir()
    (fields / 'firmware-prefix.bin').write_bytes(parts[0])
    (fields / 'firmware-suffix.bin').write_bytes(parts[1])
    shutil.copyfile(out / 'firmware.nm', fields / 'firmware.nm')
    for f in ('resident.nm', 'resident.bin'):
        fixture = mp.R7 / 'cpu-handoff' / f
        mp.pin(fixture, identity.PINS[fixture])
        shutil.copyfile(fixture, fields / f)
    acpi = identity.check_profile(fields, mp.BASE)
    require(acpi == reference['acpi'], 'passive ACPI replay differs from identity control')
    names = ('_start', '_end', 'diagnostic_media', 'diagnostic_media_end', '__wrap_main_loop',
             'mocha_show_facts', 'mocha_board_facts', 'puts', 'printf', 'video_sync_all', 'udelay',
             'do_bootefi_exec', 'winprobe_install_acpi')
    result = dict(format='mocha-passive-board-facts-1',
                  scope='Host linker, complete artifact readback and synthetic ACPI checks only.',
                  physical_boot=False, physical_values=None, windows_scheduled_cpus=None,
                  image=NAME, bytes=layout['image_bytes'], sha256=image_hash, layout=layout,
                  gpt_sha256=mp.GPT_HASH, source_image=mp.SOURCE.name, source_image_sha256=mp.PINS[mp.SOURCE],
                  source_receipt_sha256=mp.PINS[mp.RECEIPT], source_prefix_sha256=mp.PFX_HASH,
                  source_suffix_sha256=mp.SFX_HASH, identical_entire_gpt=True,
                  inherited_wim_sha256=media['wim_sha256'], inherited_boot_chain=media['boot_chain'],
                  reference_raw_sha256=mp.RAW_HASH, reference_map_sha256=mp.PINS[mp.CONTROL / 'firmware.nm'],
                  raw_sha256=sha(raw), map_sha256=sha(out / 'firmware.nm'), control_link_inputs=len(inputs),
                  link_inputs=len(link), passive_publisher_sha256=mp.PUB_HASH, objects=objects,
                  added_link_inputs=['facts.o'], replaced_link_inputs=['diagnostic.o'],
                  source_sha256={str(p.relative_to(ROOT)): sha(p) for p in
                                 (Path(__file__).resolve(), FACTS, OBSERVER, mp.LAUNCH,
                                  HERE.parent / 'cpu-mp-field/build.py')},
                  symbols={k: hex(sym[k]) for k in names}, linked_calls=chain, reader_opcodes=reader_ops,
                  passive_acpi_control_replay=acpi, physical_block_write_erase_return_zero=True,
                  ap_launch_linked=False, mp_query_linked=False, signed_boot_manager_replaced=False)
    (out / 'verification.json').write_text(json.dumps(result, indent=2) + '\n')
    (out / 'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.name}\n' for p in sorted(out.iterdir())))
    return result


def tree_hashes(folder):
    return {p.name: sha(mp.regular(p)) for p in folder.iterdir()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--publish', action='store_true', help='create a new host-only bundle; never overwrite')
    mode.add_argument('--verify', action='store_true', help='build in scratch and compare every published byte')
    args = parser.parse_args()
    if args.publish:
        require(not os.path.lexists(OUT), 'already published; use --verify')
    else:
        require(OUT.is_dir() and not OUT.is_symlink(), 'no safe published result to verify')
    with tempfile.TemporaryDirectory(prefix='mocha-board-facts-', dir='/var/tmp') as tmp:
        work = Path(tmp)
        out = work / 'out'
        out.mkdir()
        result = build(work, out)
        hashes = tree_hashes(out)
        require(hashes[NAME] == result['sha256'], 'readback image hash differs')
        if args.verify:
            require(tree_hashes(OUT) == hashes, 'published results differ from clean build')
        else:
            with tempfile.TemporaryDirectory(prefix='.board-facts-', dir=OUT.parent) as stage:
                dest = Path(stage) / 'out'
                shutil.copytree(out, dest)
                require(not os.path.lexists(OUT) and tree_hashes(dest) == hashes, 'output exists or copy differs')
                dest.rename(OUT)
        print(f"PASS {NAME}: {result['bytes']} bytes, SHA-256 {result['sha256']}; entire source GPT identical.")


if __name__ == '__main__':
    main()
