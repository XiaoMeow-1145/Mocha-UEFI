#!/usr/bin/python3
"""Build or verify a new passive RAM PE field image; host regular files only."""
import argparse
import hashlib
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
R7 = ROOT / 'build/windows-triad-r7'
ID = HERE.parent / 'cpu-smbios-identity'
BASE = R7 / 'passive-board'
CONTROL = R7 / 'ram-passive-cpu-identity-1'
SOURCE = R7 / 'ram-passive-audio-channel-1/mocha-triad-passive-audio-channel-1.img'
RECEIPT = SOURCE.parent / 'verification.json'
OUT = R7 / 'ram-passive-cpu-mp-channel-1'
NAME = 'mocha-triad-passive-cpu-mp-channel-1.img'
LAUNCH = ROOT / 'windows-desktop/sd_diagnostic.c'
QUERY = ROOT / 'cpu-r6/efi-mp-query'
OBSERVER = HERE / 'observe.h'
PFX_HASH = 'b5a052bf8ce32fea5d2cbc927131497ee25be2c35bcbb503f2f32d6b8e30e24d'
SFX_HASH = 'e65344097f01a4c51ac3a821173efca0aa30ed7b971c3faaeea84bad8e3df6a2'
RAW_HASH = '7e78f81c116f365e2a173b05bd0a8c79277fe599a73648ab870ce1c3b0ccdf91'
GPT_HASH = '921cb4285da38cf6bdad9a8b0ab318cfd95810f3a42862e7bbbfa1242352e06a'
PUB_HASH = '9d869b59fb450a1a7af2cace729c2852564936089e34df1006c065a7ba2b7c0b'
PINS = {
    SOURCE: '3f70ded2773031a9923041cc641bd80ff58c7744745c4a49dab2678694ef6cf1',
    RECEIPT: 'a909d61af26f6d7542b4df78ec7f02614e49580e38caa40d1783d9d5ee2574f6',
    CONTROL/'verification.json': '3a2d76878fe18b924a3de8a0ae7a64ff4386c1d284720fa25846406f63675390',
    CONTROL/'firmware.nm': '9a7f63a3dfccbf67254a74e9fe0126166e9cbd4424cdc044e113ba0078a78f6c',
    ID/'build.py': 'a6feee24c42aa03f54b50c8becdf7575fcc5cb2c37a5bd69c963a6478bf689f5',
    ID/'processor.inc': '5201846eece420719739519a801191d302be0ad4045b11df9673edc877839054',
    LAUNCH: '9b49c2902e2f5924508bce025ada892cb5f82fcddfe124843e0e2fa5dc64ced5',
    QUERY/'query.c': '280875efa3209f98f61dd58b73fb9b4b2e0d8137ae4a877489f5984c9ff75b63',
    QUERY/'efi_abi.h': '1311ebf227ff841f62ad7461d748de7a6009cc926eb4440fa962e3c2e344cb12',
}
# Load under its own name: both archived recipes are themselves called build.py.
sys.path.insert(0, str(ID))
spec = importlib.util.spec_from_file_location('mocha_passive_identity', ID/'build.py')
identity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(identity)
fw, owner = identity.fw, identity.owner
require, sha, run, pfx = fw.require, fw.sha, fw.run, owner.PFX
RECIPE = 'common/.main.o.cmd'
QUERY_FLAGS = ('-march=armv7-a', '-marm', '-mabi=aapcs', '-mfloat-abi=soft', '-ffixed-r9',
               '-fno-pie', '-fno-pic', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
               '-fno-jump-tables', '-Defi_main=mocha_mp_inventory', '-Werror')
SOURCE_CHAIN = ('uclass_get_device_by_ofnode', 'mmc_get_mmc_dev', 'efi_init_obj_list',
                'efi_install_fdt', 'winprobe_install_acpi', 'blkmap_create_ramdisk',
                'efi_dp_from_name', 'efi_load_image', 'efi_handle_protocol',
                'efi_disk_get_device_name', 'strcmp', 'icache_status', 'do_bootefi_exec')
MARKERS = (b'begin schema=mp-query/1 phase=pre-ebs r6_binding=none\0',
           b'Mocha R7 | query rc=%08lx | Windows continues in 15 seconds\n\0')


def read_json(path):
    return json.loads(path.read_bytes())


def regular(path):
    require(path.is_file() and not path.is_symlink(), 'not a regular input: '+str(path))
    return path


def pin(path, expected):
    require(sha(regular(path)) == expected, 'input digest mismatch: '+str(path))


def prepare_control(work):
    inputs, wrappers, _ = fw.inputs_for(work, 'winpe')
    dt, _ = fw.compile_efi(work, inputs)
    require(len(inputs) == 392 and not wrappers and sha(dt) == owner.PINS[BASE/'board-touch.dtb'],
            'not the pinned passive RAM board')
    shutil.copyfile(BASE/'passive-acpi.c', work/'cpu0-publisher.inc')
    pub = work/'ownerless-acpi.o'
    flags = ('-DCONFIG_MOCHA_R7=1', '-I'+str(work), '-I'+str(owner.GUARD.parent),
             '-I'+str(work/'src'/fw.EFI), '-Werror')
    fw.compile_object(RECIPE, identity.OWNER/'board-publisher.c', pub, flags)
    require(sha(pub) == PUB_HASH, 'passive publisher object changed')
    fw.replace(inputs, work/'acpi.o', pub)
    smbios = work/'smbios-identity.o'
    fw.compile_object('lib/.smbios.o.cmd', identity.staged_writer(work), smbios, ('-I'+str(ID), '-Werror'))
    fw.replace(inputs, 'lib/smbios.o', smbios)
    sym = fw.link(work, inputs, 'control', wrappers)
    raw = work/'control.bin'
    require(sha(raw) == RAW_HASH, 'unmodified board did not reproduce the identity raw link')
    require(run([pfx+'nm', '-n', '--defined-only', work/'control.elf']).encode() ==
            (CONTROL/'firmware.nm').read_bytes(), 'identity map differs')
    prefix, suffix = fw.package_parts(BASE/'firmware-prefix.bin', raw, sym, dt, 'winpe')
    require((fw.digest(prefix), fw.digest(suffix)) == (PFX_HASH, SFX_HASH), 'control exterior differs')
    return inputs, wrappers, dt, (prefix, suffix)


def insert_observer(work, inputs):
    pristine = LAUNCH.read_text()
    header = '#include <mmc.h>\n#endif'
    call = '\tvideo_sync_all();\n\tstatus = do_bootefi_exec(image, NULL);'
    require(pristine.count(header) == pristine.count(call) == 1, 'launcher insertion points changed')
    launcher = work/'sd_diagnostic.c'
    launcher.write_text(pristine.replace(header, '#include <mmc.h>\n#include "observe.h"\n#endif')
                        .replace(call, call.replace('\n\tstatus', '\n\tmocha_show_mp();\n\tstatus')))
    observer_link = list(inputs)
    obj = work/'diagnostic-observer.o'
    fw.compile_object(RECIPE, launcher, obj, ('-DMOCHA_SD_BOARD_PE', '-I'+str(HERE), '-Werror'))
    fw.replace(observer_link, work/'diagnostic.o', obj)
    query = work/'query.o'
    fw.compile_object(RECIPE, QUERY/'query.c', query, QUERY_FLAGS)
    require(not run([pfx+'nm', '-u', query]).strip(), 'query unexpectedly depends on an external routine')
    at = observer_link.index(str(obj))
    observer_link.insert(at+1, str(query))
    require(observer_link[:at] == inputs[:at] and observer_link[at+2:] == inputs[at+1:]
            and inputs[at] == str(work/'diagnostic.o') and len(observer_link) == len(inputs)+1,
            'more than one replaced launcher and one added query object')
    require(not any(re.search(r'(ap_entry|parking_v1|resident|tegra124_late)[.]o$', x) for x in observer_link),
            'AP component in board link')
    return observer_link, dict(control_launcher_object=sha(work/'diagnostic.o'), staged_launcher=sha(launcher),
                               candidate_launcher_object=sha(obj), query_object=sha(query),
                               observer_header=sha(OBSERVER), query_flags=list(QUERY_FLAGS))


def read_back(path, control, candidate, sym, dt):
    before, after = control
    prefix, suffix = candidate
    size = fw.DISK_SIZE
    require(len(before) == 968704 and len(after) == 112640 and size == 256 << 20,
            'unexpected source extents')
    with SOURCE.open('rb') as src, path.open('xb') as dest:
        require(src.read(len(before)) == before, 'source does not contain the identity control link')
        dest.write(prefix)
        for pos in range(0, size, 4 << 20):
            data = src.read(min(4 << 20, size-pos))
            require(len(data) == min(4 << 20, size-pos), 'short source disk')
            dest.write(data)
        require(src.read() == after, 'retained source suffix differs')
        dest.write(suffix)
    whole, disk = hashlib.sha256(), hashlib.sha256()
    with path.open('rb') as out, SOURCE.open('rb') as src:
        src.seek(len(before))
        p = out.read(len(prefix))
        require(p == prefix, 'candidate prefix readback differs')
        whole.update(p)
        for pos in range(0, size, 4 << 20):
            n = min(4 << 20, size-pos)
            data = out.read(n)
            require(len(data) == n and data == src.read(n), 'candidate GPT differs')
            whole.update(data); disk.update(data)
        s = out.read()
        require(s == suffix and src.read() == after and disk.hexdigest() == GPT_HASH,
                'target suffix, source suffix or disk hash differs')
        whole.update(s)
    length = len(prefix)+size+len(suffix)
    loc = sym['_end'] - sym['diagnostic_media_end']
    metadata = tuple(struct.unpack_from('<10I', prefix, 8))
    require(path.stat().st_size == length and suffix[loc:loc+dt.stat().st_size] == dt.read_bytes()
            and not any(suffix[loc+dt.stat().st_size:]) and prefix[:8] == b'ANDROID!'
            and metadata[0] == sym['_end']-sym['_start']+dt.stat().st_size
            and before[:8]+before[12:fw.PAGE] == prefix[:8]+prefix[12:fw.PAGE],
            'Android header/DT/padding readback differs')
    return whole.hexdigest(), dict(page_bytes=fw.PAGE, disk_offset=len(prefix), disk_bytes=size,
                                   suffix_offset=len(prefix)+size, suffix_bytes=len(suffix), image_bytes=length,
                                   prefix_sha256=fw.digest(prefix), suffix_sha256=fw.digest(suffix),
                                   dtb_offset=len(prefix)+size+loc, dtb_sha256=sha(dt))


def linked_checks(work, sym, parts):
    prefix, suffix = parts
    def at(name, n):
        off = fw.PAGE + sym[name] - sym['_start']
        require(fw.PAGE <= off <= len(prefix)-n, 'symbol outside prefix: '+name)
        return prefix[off:off+n]
    def dis(name):
        return run([pfx+'objdump', '--disassemble='+name, work/'firmware.elf'])
    def calls(name):
        return [(int(a,16), target) for a,target in re.findall(
            r'^\s*([\da-f]+):\s+[\da-f]+\s+bl\w*\s+[\da-f]+ <([^>]+)>', dis(name), re.M)]
    def sequence(name, expected):
        edges = calls(name); out=[]; idx = 0
        for target in expected:
            while idx < len(edges) and edges[idx][1] != target:
                idx += 1
            require(idx < len(edges), 'missing linked '+name+' -> '+target)
            out.append(dict(caller=name, pc=hex(edges[idx][0]), callee=target, target=hex(sym[target])))
            idx += 1
        return out
    require(not any(re.search(r'mocha_(ap_|smc)|parking_v1|cpu_extra_aml|^resident_|^mocha_late', k) for k in sym)
            and all('__wrap_'+x in sym for x in fw.WRAP) and not {
                'legacy_card_main_loop','start_windows','start_checked_sd','probe_write'} & sym.keys(),
            'unexpected AP or physical-media entry')
    for name in ('__wrap_blk_dwrite', '__wrap_blk_derase'):
        require(at(name, 8) == bytes.fromhex('0000a0e31eff2fe1'), 'physical block guard differs')
    aml = (BASE/'dsdt-1cpu.aml').read_bytes()[36:]
    require(at('cpu_aml', len(aml)) == aml and all(x in prefix for x in MARKERS)
            and b'/EFI/BOOT/BOOTARM.EFI\0' in prefix and b'blkmap %d:1\0' in prefix,
            'CPU0 table, query text or guarded boot path missing')
    chain = sequence('__wrap_main_loop', (*SOURCE_CHAIN[:-1], 'video_sync_all', 'mocha_show_mp', SOURCE_CHAIN[-1]))
    count = [target for _,target in calls('__wrap_main_loop')]
    require(count.count('mocha_show_mp') == count.count('do_bootefi_exec') == 1, 'ambiguous dispatch')
    chain += sequence('mocha_show_mp', ('__efi_exit_check','mocha_mp_inventory','__efi_entry_check','printf','video_sync_all'))
    chain += sequence('efi_init_obj_list', ('efi_initialize_system_table','efi_gop_register'))
    chain += sequence('efi_gop_register', ('efi_add_protocol','efi_add_protocol'))
    chain += sequence('do_bootefi_exec', ('efi_start_image',))
    locate, = struct.unpack_from('<I', at('efi_boot_services',0xb0), 0xac)
    require(locate == sym['efi_locate_protocol'], 'incorrect linked BootServices.LocateProtocol slot')
    return chain


def build(work, out):
    for path, expected in {**PINS, **{p:owner.PINS[p] for p in (BASE/'passive-acpi.c', BASE/'board-touch.dtb',
                                         BASE/'dsdt-1cpu.aml', owner.GUARD)}}.items():
        pin(path, expected)
    media, reference = read_json(RECEIPT), read_json(CONTROL/'verification.json')
    require(media['sha256'] == PINS[SOURCE] and media['gpt_sha256'] == GPT_HASH
            and reference['raw_sha256'] == RAW_HASH and reference['map_sha256'] == PINS[CONTROL/'firmware.nm'],
            'input receipts disagree')
    regular(OBSERVER)
    inputs, wrappers, dt, control = prepare_control(work)
    observer_link, objects = insert_observer(work, inputs)
    sym = fw.link(work, observer_link, 'firmware', wrappers)
    nm = run([pfx+'nm', '-n', '--defined-only', work/'firmware.elf'])
    (out/'firmware.nm').write_text(nm)
    raw = work/'firmware.bin'
    parts = fw.package_parts(BASE/'firmware-prefix.bin', raw, sym, dt, 'winpe')
    chain = linked_checks(work, sym, parts)
    image_hash, layout = read_back(out/NAME, control, parts, sym, dt)
    # Exercise the actual candidate ACPI publisher, with AP pages offered as hostile-to-the-claim inputs.
    fields = work/'field-acpi'; fields.mkdir()
    (fields/'firmware-prefix.bin').write_bytes(parts[0]); (fields/'firmware-suffix.bin').write_bytes(parts[1])
    shutil.copyfile(out/'firmware.nm', fields/'firmware.nm')
    for f in ('resident.nm', 'resident.bin'):
        fixture = R7/'cpu-handoff'/f
        pin(fixture, identity.PINS[fixture])
        shutil.copyfile(fixture, fields/f)
    acpi = identity.check_profile(fields, BASE)
    require(acpi == reference['acpi'], 'passive ACPI replay differs from identity control')
    names = ('_start','_end','diagnostic_media','diagnostic_media_end','__wrap_main_loop',
             'mocha_show_mp','mocha_mp_inventory','systab','efi_boot_services','efi_locate_protocol',
             'efi_obj_list','efi_con_out','efi_gop_guid','efi_init_obj_list','efi_gop_register',
             'do_bootefi_exec','efi_start_image','efi_exit_boot_services','winprobe_install_acpi')
    result = dict(format='mocha-passive-cpu-mp-channel-1', scope='Host linker, complete artifact readback and synthetic ACPI checks only.',
                  physical_boot=False, physical_gop=None, physical_mp=None, windows_scheduled_cpus=None,
                  image=NAME, bytes=layout['image_bytes'], sha256=image_hash, layout=layout, gpt_sha256=GPT_HASH,
                  source_image=SOURCE.name, source_image_sha256=PINS[SOURCE], source_receipt_sha256=PINS[RECEIPT],
                  source_prefix_sha256=PFX_HASH, source_suffix_sha256=SFX_HASH, identical_entire_gpt=True,
                  inherited_wim_sha256=media['wim_sha256'], inherited_boot_chain=media['boot_chain'],
                  reference_raw_sha256=RAW_HASH, reference_map_sha256=PINS[CONTROL/'firmware.nm'],
                  raw_sha256=sha(raw), map_sha256=sha(out/'firmware.nm'), control_link_inputs=len(inputs),
                  link_inputs=len(observer_link), passive_publisher_sha256=PUB_HASH, objects=objects,
                  added_link_inputs=['query.o'], replaced_link_inputs=['diagnostic.o'],
                  source_sha256={str(p.relative_to(ROOT)):sha(p) for p in
                                 (Path(__file__).resolve(), OBSERVER, LAUNCH, QUERY/'query.c', QUERY/'efi_abi.h')},
                  symbols={k:hex(sym[k]) for k in names}, linked_calls=chain, passive_acpi_control_replay=acpi,
                  physical_block_write_erase_return_zero=True, ap_launch_linked=False, protocol_provider_added=False,
                  query_result_is_windows_boot_gate=False, signed_boot_manager_replaced=False)
    (out/'verification.json').write_text(json.dumps(result, indent=2)+'\n')
    (out/'SHA256SUMS').write_text(''.join(f'{sha(p)}  {p.name}\n' for p in sorted(out.iterdir())))
    return result


def tree_hashes(folder):
    return {p.name:sha(regular(p)) for p in folder.iterdir()}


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
    with tempfile.TemporaryDirectory(prefix='mocha-cpu-mp-field-', dir='/var/tmp') as tmp:
        work = Path(tmp); out = work/'out'; out.mkdir()
        result = build(work, out)
        hashes = tree_hashes(out)
        require(hashes[NAME] == result['sha256'], 'readback image hash differs')
        if args.verify:
            require(tree_hashes(OUT) == hashes, 'published results differ from clean build')
        else:
            with tempfile.TemporaryDirectory(prefix='.cpu-mp-field-', dir=OUT.parent) as stage:
                dest = Path(stage)/'out'; shutil.copytree(out, dest)
                require(not os.path.lexists(OUT) and tree_hashes(dest) == hashes, 'output exists or copy differs')
                dest.rename(OUT)
        print(f"PASS {NAME}: {result['bytes']} bytes, SHA-256 {result['sha256']}; entire source GPT identical.")


if __name__ == '__main__':
    main()
