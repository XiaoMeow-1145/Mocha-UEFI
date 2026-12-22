#!/usr/bin/python3 -B
"""Offline build of the one-CPU "Tegra timer extension" RAM PE candidate. Never packs an image; nothing
here runs on a device.

Baseline: ../cpu-mp-field (image 07d8a7bb..., ran on the board on 2026-12-05 and 2026-12-07 and entered
Windows 15035 PE with one CPU). Two things change, nothing else:

  firmware  the ACPI publisher object only. Its source is the pinned passive publisher with three text
            edits (EDITS below): root entry 2 is a CSRT (one resource group NVDA / device 0x000A with five
            timer descriptors) instead of the GTDT. No GTDT is published. The firmware gets no new register
            access, no AP code and no new call; the GTDT structure is still filled but nothing points at it.
  media     the same 256 MiB RAM disk, with two changes inside boot.wim: the unmodified, Microsoft-signed
            HalExtTegra2.dll from Windows RT 8.0 in \\Windows\\System32, and one registry key with one
            value in the SYSTEM hive (what the RT 8.0 INF writes). BCD, boot manager, boot.sdi and every
            other file are untouched.

Steps, one scratch directory:
  1. ../cpu-mp-field's control and observer links; the result must equal the published 2026-12-07 link;
  2. the candidate link: only the publisher object differs;
  3. replay.py runs both linked publishers (Unicorn) and compares every table;
  4. the media: built once by --write-media (a WIM rebuild is not byte-reproducible), afterwards only read
     back: whole-disk comparison outside boot.wim, per-file comparison of the two WIMs, registry value map.
--write creates receipt.json once; --verify compares a fresh run with it.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
TRIAD = HERE.parent
ROOT = TRIAD.parent
R7 = ROOT / 'build/windows-triad-r7'
MPDIR = TRIAD / 'cpu-mp-field'
OUT = R7 / 'timer-halext-board-1'
MEDIA = R7 / 'media/pe1-tegratimer-1'
GPT_NAME = 'mocha-triad-r7-tegratimer.gpt'
EXT = ROOT / 'build/qemu-rt8-timer/reference/stock-HalExtTegra2.dll'
EXT_SHA = '9235e4b3886ee1ed0314274a622fe3e25f6991537da9f3b14abef06bc1cc7331'
EXT_WIM_PATH = '/Windows/System32/HalExtTegra2.dll'
HIVE_WIM_PATH = '/Windows/System32/config/SYSTEM'
KEY, VALUE, DATA = 'VEN_NVDA&DEV_000A', 'HALExtension', 'HalExtTegra2.dll'
RECEIPT = HERE / 'receipt.json'
ESP_OFFSET = 1 << 20
FIXED_TIME = 1480000000                     # mtime given to the two files added to the WIM and to boot.wim

PINNED = {
    MPDIR / 'build.py': '9d45b0e58b1ba4656a10392e789d6d8fd7e6144ab1734d2c38adacdf1edf13c3', MPDIR / 'observe.h': '64f7a14fe0bcee4157710e6e41c3eb336d377519501d162f93d897ed71da6946', HERE / 'replay.py': None,
    R7 / 'ram-passive-cpu-mp-channel-1/verification.json': '1a2a5d7446fe4d1de32e1e530bead21f2c9aea424b11f1af91e6a1ee68e993ff',
    R7 / 'ram-passive-cpu-mp-channel-1/firmware.nm': '01a64f7cc22893c37bb1166e4ce4b232f55030f4c1c4c111cc6536a2cb778038',
    R7 / 'passive-board/passive-acpi.c': '0fe2ed7499659b01ba7ae5920bcd810ef5457e32fd4b27594ef0f1c86c9fd90f',
    EXT: EXT_SHA,
    TRIAD / 'EXPERIMENT-HOLDS.md': 'e0f0b2567e7ac744abc382cc20c817c542fdb85f7905388c16ad4815b6011380',
}
BASE_IMAGE_SHA = '07d8a7bbfd6de3d1ec0172dac561866150d31f88289d7c2ffa73091859238f5b'
BASE_RAW_SHA = '31461f9e40e7d5914b5e2dbb0d397d2c3b6d220aa25e9359bf25e1cc7a817ab3'
BASE_WIM_SHA = '7b0ca63fdc05a3a7f91bb403c755189a7085f9fd543aa84a05da69e5010241a9'


def file_sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for part in iter(lambda: f.read(1 << 20), b''):
            h.update(part)
    return h.hexdigest()


def need(ok, message):
    if not ok:
        raise SystemExit('FAIL: ' + message)


for _path, _digest in PINNED.items():
    need(_path.is_file() and not _path.is_symlink(), f'missing input: {_path}')
    need(_digest is None or file_sha(_path) == _digest, f'pinned file changed: {_path}')


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


mp = load('mocha_cpu_mp_field_build_for_timer', MPDIR / 'build.py')
rp = load('mocha_timer_halext_replay', HERE / 'replay.py')
fw, identity, owner, pfx = mp.fw, mp.identity, mp.owner, mp.pfx
sys.path.insert(0, str(ROOT / 'windows-desktop'))
import deploy_media as dm  # noqa: E402  (tool wrappers: wimlib, mtools, hivex)


# ---- firmware ---------------------------------------------------------------------------------------
def csrt_body():
    desc = b''.join(struct.pack('<IHHI', 12, 2, 0, uid) for uid in range(5))        # type 2 = timer
    return struct.pack('<I4sIHHHHI', 24 + len(desc), b'NVDA', 0, 0x000a, 0, 0, 0, 0) + desc


def edits():
    data = ', '.join(f'0x{b:02x}' for b in csrt_body())
    return [
        ('struct winacpi_tables {',
         f'static const u8 csrt_body[] = {{ {data} }};\n\nstruct winacpi_tables {{'),
        # Last member: every existing table keeps its address inside the page.
        ('\tu8 gpu_table[sizeof(gpu_ssdt)] __aligned(16);\n',
         '\tu8 gpu_table[sizeof(gpu_ssdt)] __aligned(16);\n'
         '\tu8 csrt[sizeof(struct acpi_table_header) + sizeof(csrt_body)] __aligned(16);\n'),
        ('\ttables->rsdt.entry[2] = nomap_to_sysmem(&tables->gtdt);\n',
         '\tmemcpy(tables->csrt + sizeof(struct acpi_table_header), csrt_body, sizeof(csrt_body));\n'
         '\twinacpi_header((struct acpi_table_header *)tables->csrt, "CSRT", sizeof(tables->csrt), 0);\n'
         '\ttables->rsdt.entry[2] = nomap_to_sysmem(tables->csrt);\t/* no GTDT is published */\n'),
    ]


def candidate_source():
    text = (R7 / 'passive-board/passive-acpi.c').read_text()
    for old, new in edits():
        need(text.count(old) == 1, f'anchor not found exactly once: {old!r}')
        text = text.replace(old, new)
    return text


def names(path):
    return sorted(line.split()[2] for line in path.read_text().splitlines() if len(line.split()) == 3)


def firmware(work, out):
    base = json.loads((R7 / 'ram-passive-cpu-mp-channel-1/verification.json').read_bytes())
    need(base['sha256'] == BASE_IMAGE_SHA and base['raw_sha256'] == BASE_RAW_SHA and
         base['inherited_wim_sha256'] == BASE_WIM_SHA, 'baseline receipt is not the 2026-12-07 image')
    for path, expected in mp.PINS.items():
        mp.pin(path, expected)
    inputs, wrappers, dt, _ = mp.prepare_control(work)
    observer_link, objects = mp.insert_observer(work, inputs)
    # 1. the link that ran on the board
    sym0 = fw.link(work, observer_link, 'base', wrappers)
    need(file_sha(work / 'base.bin') == BASE_RAW_SHA, 'the 2026-12-07 link did not reproduce')
    (work / 'base.nm').write_text(fw.run([pfx + 'nm', '-n', '--defined-only', work / 'base.elf']))
    need(file_sha(work / 'base.nm') == base['map_sha256'], 'the 2026-12-07 symbol map did not reproduce')
    parts0 = fw.package_parts(mp.BASE / 'firmware-prefix.bin', work / 'base.bin', sym0, dt, 'winpe')
    need([fw.digest(p) for p in parts0] == [base['layout']['prefix_sha256'], base['layout']['suffix_sha256']],
         'the 2026-12-07 exterior did not reproduce')
    # 2. the candidate: one object replaced
    cand = work / 'timer-src'
    cand.mkdir()
    source = candidate_source()
    (cand / 'cpu0-publisher.inc').write_text(source)
    pub = work / 'timer-acpi.o'
    flags = ('-DCONFIG_MOCHA_R7=1', '-I' + str(cand), '-I' + str(owner.GUARD.parent),
             '-I' + str(work / 'src' / fw.EFI), '-Werror')
    fw.compile_object(mp.RECIPE, identity.OWNER / 'board-publisher.c', pub, flags)
    link = list(observer_link)
    fw.replace(link, work / 'ownerless-acpi.o', pub)
    need([i for i, (a, b) in enumerate(zip(observer_link, link)) if a != b] ==
         [observer_link.index(str(work / 'ownerless-acpi.o'))] and len(link) == len(observer_link),
         'more than the publisher object changed')
    sym = fw.link(work, link, 'firmware', wrappers)
    (out / 'firmware.nm').write_text(fw.run([pfx + 'nm', '-n', '--defined-only', work / 'firmware.elf']))
    parts = fw.package_parts(mp.BASE / 'firmware-prefix.bin', work / 'firmware.bin', sym, dt, 'winpe')
    chain = mp.linked_checks(work, sym, parts)                 # no AP symbol, block write/erase stubs, boot chain
    old, new = names(work / 'base.nm'), names(out / 'firmware.nm')
    extra = list(new)
    for n in old:
        need(n in extra, 'symbol lost: ' + n)
        extra.remove(n)
    need(extra == ['csrt_body'], f'defined symbols differ by more than csrt_body: {extra}')
    (out / 'firmware-prefix.bin').write_bytes(parts[0])
    (out / 'firmware-suffix.bin').write_bytes(parts[1])
    (out / 'cpu0-publisher.inc').write_text(source)
    # 3. replay both linked publishers
    tables = {}
    for tag, (prefix, suffix), nm in (('base', parts0, work / 'base.nm'), ('timer', parts, out / 'firmware.nm')):
        d = work / ('replay-' + tag)
        d.mkdir()
        (d / 'firmware-prefix.bin').write_bytes(prefix)
        (d / 'firmware-suffix.bin').write_bytes(suffix)
        shutil.copyfile(nm, d / 'firmware.nm')
        tables[tag] = rp.tables(d, mp.BASE)
    acpi = rp.compare(tables['base'], tables['timer'], csrt_body())
    with (R7 / 'ram-passive-cpu-mp-channel-1/mocha-triad-passive-cpu-mp-channel-1.img').open('rb') as f:
        need(f.read(len(parts0[0])) == parts0[0], 'the published 2026-12-07 image does not start with the base link')
    return dict(baseline=dict(image_sha256=BASE_IMAGE_SHA, raw_sha256=BASE_RAW_SHA, map_sha256=base['map_sha256'],
                              reproduced=True, link_inputs=len(observer_link)),
                publisher=dict(source='build/windows-triad-r7/passive-board/passive-acpi.c',
                               source_sha256=PINNED[R7 / 'passive-board/passive-acpi.c'],
                               edits=[dict(old=o, new=n) for o, n in edits()],
                               staged_sha256=hashlib.sha256(source.encode()).hexdigest(),
                               base_object_sha256=file_sha(work / 'ownerless-acpi.o'), object_sha256=file_sha(pub)),
                csrt_body_hex=csrt_body().hex(), changed_link_inputs=['ownerless-acpi.o -> timer-acpi.o'],
                added_symbols=['csrt_body'], observer_objects=objects,
                raw_sha256=file_sha(work / 'firmware.bin'), elf_sha256=file_sha(work / 'firmware.elf'),
                map_sha256=file_sha(out / 'firmware.nm'),
                prefix=dict(bytes=len(parts[0]), sha256=fw.digest(parts[0])),
                suffix=dict(bytes=len(parts[1]), sha256=fw.digest(parts[1])),
                symbols={k: hex(sym[k]) for k in ('_start', '_end', 'diagnostic_media', 'diagnostic_media_end',
                                                 'winprobe_install_acpi', 'cpu_aml', 'csrt_body')},
                linked_calls=chain, acpi_replay=acpi)


# ---- media ------------------------------------------------------------------------------------------
def tool(name, *args, **kw):
    return dm.run(name, *args, **kw)


def extract_disk(dest):
    src = mp.SOURCE
    need(file_sha(src) == mp.PINS[src], 'source image changed')
    with src.open('rb') as f, dest.open('xb') as o:
        f.seek(968704)
        for _ in range(64):
            o.write(f.read(4 << 20))
    need(file_sha(dest) == mp.GPT_HASH, 'not the RAM disk of the 2026-12-07 image')


def fat_list(disk):
    text = tool('mdir', '-i', f'{disk}@@{ESP_OFFSET}', '-/', '-b', '::').stdout.decode()
    return sorted(line.strip()[2:].lstrip('/') for line in text.splitlines() if line.strip() and not line.rstrip().endswith('/'))


def fat_read(disk, name):
    return tool('mcopy', '-i', f'{disk}@@{ESP_OFFSET}', '::/' + name, '-').stdout


def wim_listing(wim):
    """path -> its directory record (attributes, security descriptor, times, stream hashes and sizes), and the
    hard-link groups as sets of paths. Link group numbers are renumbered by a rebuild, so they are compared
    as sets; positions inside the WIM file are not compared."""
    text = tool('wimlib-imagex', 'dir', wim, '1', '--detailed').stdout.decode('utf-8', 'replace')
    records, groups = {}, {}
    for block in re.split(r'\n(?=-{10,}\n)', text):
        m = re.search(r'^Full Path\s*=\s*"(.*)"$', block, re.M)
        if not m:
            continue
        keep = [line for line in block.splitlines()
                if re.match(r'\s*(Short Name|Attributes|Security Descriptor|Reparse Tag|Creation Time|'
                            r'Last Write Time|Link Count|Hash|Uncompressed size|.*data stream)', line)]
        records[m[1]] = '\n'.join(keep)
        g = re.search(r'^Link Group ID\s*=\s*(\S+)$', block, re.M)
        if g and not re.search(r'^Link Count\s*=\s*1$', block, re.M):
            groups.setdefault(g[1], set()).add(m[1])
    return records, {frozenset(v) for v in groups.values() if len(v) > 1}


def hive_map(path):
    hivex = dm.hivex_module()
    hive = hivex.Hivex(str(path))
    result = {}

    def walk(node, where):
        values = {}
        for v in hive.node_values(node):
            t, data = hive.value_value(v)
            values[hive.value_key(v)] = (t, hashlib.sha256(data).hexdigest())
        result[where] = values
        for child in hive.node_children(node):
            walk(child, where + '\\' + hive.node_name(child))
    walk(hive.root(), '')
    return result


def control_set(hive):
    select = dm.hive_node(hive, 'Select')
    current = [hive.value_value(v) for v in hive.node_values(select) if hive.value_key(v) == 'Current'][0]
    return 'ControlSet%03d' % int.from_bytes(current[1][:4], 'little')


def write_media(scratch):
    need(not os.path.lexists(MEDIA), f'media already exists: {MEDIA}')
    with tempfile.TemporaryDirectory(dir=scratch, prefix='mocha-timer-media-') as tmp:
        work = Path(tmp)
        disk = work / GPT_NAME
        extract_disk(disk)
        wim = work / 'boot.wim'
        wim.write_bytes(fat_read(disk, 'sources/boot.wim'))
        need(file_sha(wim) == BASE_WIM_SHA, 'not the WIM of the 2026-12-07 image')
        hive_path = work / 'SYSTEM'
        hive_path.write_bytes(tool('wimlib-imagex', 'extract', wim, '1', HIVE_WIM_PATH, '--to-stdout').stdout)
        hivex = dm.hivex_module()
        hive = hivex.Hivex(str(hive_path), write=True)
        control = dm.hive_node(hive, control_set(hive) + '\\Control')
        need(control, 'no Control key')
        db = hive.node_get_child(control, 'OSExtensionDatabase')
        need(db and hive.node_get_child(db, KEY) is None, 'extension database missing or key already present')
        node = hive.node_add_child(db, KEY)
        hive.node_set_value(node, dict(key=VALUE, t=1, value=(DATA + '\0').encode('utf-16le')))
        hive.commit(str(hive_path))
        ext = work / 'HalExtTegra2.dll'
        shutil.copyfile(EXT, ext)
        for p in (ext, hive_path):
            os.utime(p, (FIXED_TIME, FIXED_TIME))
        commands = f'add "{ext}" "{EXT_WIM_PATH}"\nadd "{hive_path}" "{HIVE_WIM_PATH}"\n'
        tool('wimlib-imagex', 'update', wim, '1', '--rebuild', '--threads=2', input=commands.encode())
        tool('wimlib-imagex', 'verify', wim)
        os.utime(wim, (FIXED_TIME, FIXED_TIME))
        tool('mcopy', '-o', '-m', '-i', f'{disk}@@{ESP_OFFSET}', wim, '::/sources/boot.wim')
        report = read_media(disk, work)
        MEDIA.parent.mkdir(parents=True, exist_ok=True)
        stage = MEDIA.parent / ('.stage-' + MEDIA.name)
        need(not os.path.lexists(stage), 'stale stage directory')
        stage.mkdir()
        shutil.copyfile(disk, stage / GPT_NAME)
        need(file_sha(stage / GPT_NAME) == report['gpt_sha256'], 'published disk differs')
        (stage / 'media.json').write_text(json.dumps(report, indent=2) + '\n')
        stage.rename(MEDIA)
    return report


def read_media(disk, work):
    """Everything is derived again from the disk file and the source image."""
    base = work / 'base.gpt'
    if not base.exists():
        extract_disk(base)
    need(disk.stat().st_size == base.stat().st_size == 256 << 20, 'wrong disk size')
    files = fat_list(base)
    need(fat_list(disk) == files and 'sources/boot.wim' in files, 'FAT file list changed')
    same = {}
    for name in files:
        if name != 'sources/boot.wim':
            a = fat_read(disk, name)
            need(a == fat_read(base, name), 'boot file changed: ' + name)
            same[name] = hashlib.sha256(a).hexdigest()
    with disk.open('rb') as a, base.open('rb') as b:
        need(a.read(ESP_OFFSET) == b.read(ESP_OFFSET), 'primary GPT area changed')
        a.seek(-ESP_OFFSET, 2), b.seek(-ESP_OFFSET, 2)
        need(a.read() == b.read(), 'backup GPT area changed')
    old, new = work / 'rb-old.wim', work / 'rb-new.wim'
    old.write_bytes(fat_read(base, 'sources/boot.wim'))
    new.write_bytes(fat_read(disk, 'sources/boot.wim'))
    need(file_sha(old) == BASE_WIM_SHA, 'base WIM changed')
    tool('wimlib-imagex', 'verify', new)
    info = tool('wimlib-imagex', 'info', new).stdout.decode()
    need(re.search(r'^Image Count:\s+1$', info, re.M) and re.search(r'^Boot Index:\s+1$', info, re.M),
         'WIM image count or boot index changed')
    (a, links_a), (b, links_b) = wim_listing(old), wim_listing(new)
    need(links_a == links_b, 'hard-link groups changed')
    added = sorted(set(b) - set(a))
    removed = sorted(set(a) - set(b))
    changed = sorted(p for p in a if p in b and a[p] != b[p])
    need(added == [EXT_WIM_PATH] and not removed and changed == [HIVE_WIM_PATH],
         f'WIM differs in more than the two files: +{added} -{removed} ~{changed}')
    ext = tool('wimlib-imagex', 'extract', new, '1', EXT_WIM_PATH, '--to-stdout').stdout
    need(hashlib.sha256(ext).hexdigest() == EXT_SHA, 'extension differs inside the WIM')
    hives = []
    for tag, w in (('old', old), ('new', new)):
        p = work / f'rb-{tag}.SYSTEM'
        p.write_bytes(tool('wimlib-imagex', 'extract', w, '1', HIVE_WIM_PATH, '--to-stdout').stdout)
        hives.append(p)
    ha, hb = hive_map(hives[0]), hive_map(hives[1])
    hivex = dm.hivex_module()
    cs = control_set(hivex.Hivex(str(hives[1])))
    where = f'\\{cs}\\Control\\OSExtensionDatabase\\{KEY}'
    need(set(hb) - set(ha) == {where} and not set(ha) - set(hb) and all(ha[k] == hb[k] for k in ha),
         'registry differs in more than the one new key')
    need(hb[where] == {VALUE: (1, hashlib.sha256((DATA + '\0').encode('utf-16le')).hexdigest())},
         'the new key does not hold exactly the one value')
    siblings = sorted(k.rsplit('\\', 1)[1] for k in ha if k.rsplit('\\', 1)[0] == where.rsplit('\\', 1)[0])
    return dict(format='mocha-triad-r7-tegratimer-media-v1', gpt=GPT_NAME, gpt_sha256=file_sha(disk),
                base_gpt_sha256=mp.GPT_HASH, base_wim_sha256=BASE_WIM_SHA, wim_sha256=file_sha(new),
                wim_bytes=new.stat().st_size, unchanged_boot_files=same, wim_files=len(b),
                wim_added=added, wim_changed=changed, wim_removed=removed, wim_hard_link_groups=len(links_b),
                extension=dict(path=EXT_WIM_PATH, sha256=EXT_SHA, bytes=len(ext)),
                registry=dict(hive_sha256=dict(before=file_sha(hives[0]), after=file_sha(hives[1])),
                              keys=len(hb), added_key='SYSTEM' + where, value=f'{VALUE} = {DATA} (REG_SZ)',
                              other_keys_and_values_identical=True, database_keys_before=siblings),
                gpt_areas_outside_partition_identical=True)


# ---- whole run --------------------------------------------------------------------------------------
def build(work):
    out = work / 'out'
    out.mkdir()
    result = dict(format='mocha-timer-halext-board-1',
                  scope='Host only: compile, link, emulated replay of the linked ACPI publisher, and readback '
                        'of the media file. No image is packed. Not a board result.',
                  hardware_executed=False, image_packed=False, published_cpus=1,
                  firmware=firmware(work, out))
    need(MEDIA.is_dir(), 'media not built yet: run --write-media once')
    media = read_media(MEDIA / GPT_NAME, work)
    need(media == json.loads((MEDIA / 'media.json').read_bytes()), 'media.json differs from the readback')
    result['media'] = dict(media, media_json_sha256=file_sha(MEDIA / 'media.json'))
    result['scripts'] = {p.name: file_sha(p) for p in (Path(__file__).resolve(), HERE / 'replay.py')}
    result['inputs'] = {str(p.relative_to(ROOT)): file_sha(p) for p in PINNED}
    result['outputs'] = {p.name: file_sha(p) for p in sorted(out.iterdir())}
    return result, out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument('--write-media', action='store_true', help='create the media directory once')
    mode.add_argument('--write', action='store_true', help='create the output directory and receipt.json once')
    mode.add_argument('--verify', action='store_true', help='fresh run; compare with receipt.json and the outputs')
    a = ap.parse_args()
    if a.write_media:
        print(json.dumps(write_media('/var/tmp'), indent=2)[:3000])
        return
    need(a.verify == RECEIPT.exists() == OUT.exists(), 'use --write once, then --verify')
    with tempfile.TemporaryDirectory(prefix='mocha-timer-halext-', dir='/var/tmp') as tmp:
        result, out = build(Path(tmp))
        if a.write:
            stage = OUT.parent / ('.stage-' + OUT.name)
            shutil.copytree(out, stage)
            stage.rename(OUT)
            with RECEIPT.open('x') as f:
                f.write(json.dumps(result, indent=2) + '\n')
        else:
            need(result == json.loads(RECEIPT.read_bytes()), 'fresh result differs from receipt.json')
            need({p.name: file_sha(p) for p in sorted(OUT.iterdir())} == result['outputs'],
                 'published outputs differ from the fresh build')
    print('OK:', 'receipt written' if a.write else 'verified', file_sha(RECEIPT)[:16],
          'prefix', result['firmware']['prefix']['sha256'][:16], 'gpt', result['media']['gpt_sha256'][:16])


if __name__ == '__main__':
    main()
