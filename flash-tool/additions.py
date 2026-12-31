#!/usr/bin/python3 -B
"""Makes what the tool needs to turn an untouched Windows image, which the user has, into a system package: build/flash-tool/additions/.

  additions.py make      ours.bin.gz (only what this project made) and additions.json (how to put it together with the user's own files)
  additions.py renew     put the newest timer extension into the two files that exist, and change nothing else
  additions.py check     make every variant once in memory from additions.json, and look for foreign bytes and private words in ours.bin.gz

What comes out for the user is a small WIM: the list of all files of the system, and the contents of ours. All other contents stay in the user's
install.wim, which is laid beside it. Four files stand between the two: two parts of the registry, the boot partition and the WLAN driver. They are
described piece by piece, and the pieces that are not ours are copied out of files of the user (../flash-tool/recipe.py).

What goes in is less than in the package for the owner's tablet: no graphics driver and no x86run (other people's programs are in them), not the
driver for the internal memory (a test), no Chinese (Microsoft's files), and the timer extension is our own.
"""
import argparse
from concurrent.futures import ProcessPoolExecutor
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import build
import recipe
import wim

ROOT, OUT = build.ROOT, build.OUT / 'additions'
ORIGINAL = ROOT / '.deps/windows-media/15035-arm32/sources/install.wim'
STOCK = ROOT / 'build/windows-avwifi-15035/wifi/stock'                    # firmware and calibration of the WLAN chip, from Xiaomi's own system
INDEX, NAME, GUID = 1, 'Mocha Windows 10 15035', '7c5f3c0e-6d1b-4b52-9d6a-6d6f63686133'
CONFIG = '/Windows/System32/config/'
SYSTEM, DRIVERS, TEMPLATE = CONFIG + 'SYSTEM', CONFIG + 'DRIVERS', CONFIG + 'BCD-Template'
STORE, DRV, INF = '/Windows/System32/DriverStore/FileRepository/', '/Windows/System32/drivers/', '/Windows/INF/'
CATS = '/Windows/System32/CatRoot/{F750E6C3-38EE-11D1-85E5-00C04FC295EE}/'
SETUP, TIMER = '/Windows/Setup/Scripts', '/Windows/System32/mochatmr.dll'
TIME = 134428896000000000                                               # 2026-12-28 in Windows' count; the same for every file of ours
FIRMWARE = {'fw_bcmdhd.bin': '0e8f4f54977e993668f1011b89d1591f26d3c817b0a0f0028e31a83ff850d574',
            'nvram.txt': '9851e35538c8f96ca5d91a0d248310f46bfbd5c786c018e749d3733cc5083335'}
NO_WLAN = 'This is not a driver. The package was made without the firmware of the WLAN chip, so there is no WLAN.\r\n'.encode()
AFTER_SETUP = '''@echo off
rem Windows runs this once, at the end of its setup.
rem The display driver of the Mi Pad 1 takes the place of Microsoft's from the next start on: then the resolution can be chosen.
reg add "HKLM\\SYSTEM\\CurrentControlSet\\Services\\mochadisp" /v Start /t REG_DWORD /d 1 /f
'''
UAC_OFF = '''rem Chosen when the package was made: user account control off. With it on, several of Windows' own programs do not open in this build.
reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v EnableLUA /t REG_DWORD /d 0 /f
'''
need, say, sha = build.need, build.say, build.sha
sha1 = lambda data: hashlib.sha1(data).digest()


def original(paths):
    """files of the untouched image -> bytes"""
    with tempfile.TemporaryDirectory(dir='/dev/shm', prefix='mocha-orig-') as tmp:
        build.wim('extract', ORIGINAL, INDEX, *paths, '--dest-dir=' + tmp, '--no-acls', '--preserve-dir-structure')
        return {'/' + p.relative_to(tmp).as_posix(): p.read_bytes() for p in sorted(Path(tmp).rglob('*')) if p.is_file()}


def ours(paths):
    """files of the package for the owner's tablet -> bytes: installation files and catalogues of our drivers"""
    with tempfile.TemporaryDirectory(dir='/dev/shm', prefix='mocha-ours-') as tmp:
        build.wim('extract', build.OUT / 'windows.wim', 1, *paths, '--dest-dir=' + tmp, '--no-acls', '--preserve-dir-structure')
        return {'/' + p.relative_to(tmp).as_posix(): p.read_bytes() for p in sorted(Path(tmp).rglob('*')) if p.is_file()}


# ---- registry -------------------------------------------------------------------------------------------
OUR_KEYS = {
    'SYSTEM': [r'\ControlSet001\Services\MochaSdio', r'\ControlSet001\Services\MochaTouchVhf', r'\ControlSet001\Services\mochasd3', r'\ControlSet001\Services\mochawifi',
               r'\ControlSet001\Services\mochacpu', r'\ControlSet001\Services\mochadisp',
               r'\DriverDatabase\DeviceIds\ACPI\MCHA0001', r'\DriverDatabase\DeviceIds\ACPI\MOCH0001', r'\DriverDatabase\DeviceIds\ACPI\MOCH0003', r'\DriverDatabase\DeviceIds\ROOT\MCHA0001',
               r'\DriverDatabase\DeviceIds\SD\VID_02D0&PID_4354&FN_2', *(rf'\DriverDatabase\DriverInfFiles\oem{n}.inf' for n in (0, 1, 2, 3, 4, 6)),
               *(rf'\DriverDatabase\DriverPackages\{p}' for p in ('mochasd3.inf_arm_472901d8424ccce8', 'mochasd3.inf_arm_9ea880432268cedf', 'mochasd3.inf_arm_b0f1e8dadc8be740',
                                                                  'mochasdio.inf_arm_71559dc6e870fe48', 'mochatouchvhf.inf_arm_49b57bd051d4d6b0', 'mochawifi.inf_arm_4932a8966e818836'))],
    'DRIVERS': [r'\DriverDatabase\DriverInfFiles\oem5.inf', r'\DriverDatabase\DriverPackages\mochaaud.inf_arm_575cf4e5c9c6f5a9', r'\DriverDatabase\DeviceIds\ACPI\MOCH0002'],
    'WLAN': [r'\DriverDatabase\DriverInfFiles\oem7.inf', r'\DriverDatabase\DriverPackages\mochawlan.inf_arm_39855a0198d4d649', r'\DriverDatabase\DeviceIds\SD\VID_02D0&PID_4354&FN_1']}
OUR_VALUES = {                                                          # in keys that are Microsoft's
    'SYSTEM': {r'\DriverDatabase': ('OemInfMap',), r'\DriverDatabase\DeviceIds\{4d36e97d-e325-11ce-bfc1-08002be10318}': ('oem3.inf', 'oem6.inf'),
               r'\DriverDatabase\DeviceIds\{a0a588a4-c46f-4b37-b7ea-c82fe89870c6}': ('oem0.inf', 'oem1.inf', 'oem2.inf', 'oem4.inf')},
    'DRIVERS': {r'\DriverDatabase\DeviceIds\{4d36e96c-e325-11ce-bfc1-08002be10318}': ('oem5.inf',)},
    'WLAN': {r'\DriverDatabase\DeviceIds\{4d36e972-e325-11ce-bfc1-08002be10318}': ('oem7.inf',)}}


def taken(gpu, hive, what):
    """What Windows' own installer has entered for our drivers in the image for the owner's tablet: key -> {value: (type, bytes)}"""
    out = {}

    def values(node):
        return {hive.value_key(v): (hive.value_type(v)[0], hive.value_value(v)[1]) for v in hive.node_values(node)}

    def tree(key, node):
        out[key] = values(node)
        for c in hive.node_children(node):
            tree(key + '\\' + hive.node_name(c), c)
    for key in OUR_KEYS[what]:
        node = gpu.node_of(hive, key)
        need(node, key + ' is not in the image')
        tree(key, node)
    for key, names in OUR_VALUES[what].items():
        there = values(gpu.node_of(hive, key))
        out[key] = {n: there[n] for n in names}
    return out


def hives(m, before, mine):
    """(SYSTEM, DRIVERS without WLAN, DRIVERS with WLAN), out of the two of the untouched image"""
    zh, gpu = m['zh'], m['gpu']

    def plan(name, *what):
        tmp, work = zh.on_a_copy(mine[CONFIG + name])
        with tmp:
            hive = gpu.open_hive(work)
            out = {}
            for w in what:
                out.update(taken(gpu, hive, w))
        return out
    system = plan('SYSTEM', 'SYSTEM')
    system[r'\ControlSet001\Services\mochadisp']['Start'] = gpu.number(4)           # Windows does its first setup with its own; AFTER_SETUP
    system[r'\ControlSet001\Control\OSExtensionDatabase\VEN_NVDA&DEV_000A'] = {'HALExtension': gpu.text('mochatmr.dll')}
    system[r'\ControlSet001\Control\CrashControl'] = {'AutoReboot': gpu.number(0), 'DisplayParameters': gpu.number(1)}      # a blue screen stays and can be photographed

    def edit(name, p):
        def whole(hive):                                                # folders on the way that are new belong to the plan
            above = {k.rsplit('\\', n)[0] for k in p for n in range(1, k.count('\\'))}
            return {**{k: {} for k in sorted(above) if not gpu.node_of(hive, k)}, **p}
        return zh.edit(before[CONFIG + name], whole)[0]
    return edit('SYSTEM', system), edit('DRIVERS', plan('DRIVERS', 'DRIVERS')), edit('DRIVERS', plan('DRIVERS', 'DRIVERS', 'WLAN'))


# ---- files ----------------------------------------------------------------------------------------------
def files():
    """place -> content, for everything that is only ours"""
    made = {n: d for n, (d, *_) in build.drivers().items()}
    folders = {'mochaaud.inf_arm_575cf4e5c9c6f5a9': ('MochaAud', 'MochaAud.inf', (5,)), 'mochatouchvhf.inf_arm_49b57bd051d4d6b0': ('MochaTouchVhf', 'MochaTouchVhf.inf', (3,)),
               'mochawifi.inf_arm_4932a8966e818836': ('mochawifi', 'mochawifi.inf', (4,)), 'mochasdio.inf_arm_71559dc6e870fe48': ('MochaSdio', 'MochaSdio.inf', (6,)),
               'mochawlan.inf_arm_39855a0198d4d649': ('MochaWlan', 'MochaWlan.inf', (7,)), 'mochasd3.inf_arm_b0f1e8dadc8be740': ('mochasd3', 'MOCHASD3.INF', (0,)),
               'mochasd3.inf_arm_9ea880432268cedf': ('mochasd3', 'MOCHASD3.INF', (1,)), 'mochasd3.inf_arm_472901d8424ccce8': ('mochasd3', 'MOCHASD3.INF', (2,))}
    wanted = []
    for folder, (name, inf, (n,)) in folders.items():
        wanted += [f'{STORE}{folder}/{inf}', f'{STORE}{folder}/{name}.cat', f'{INF}oem{n}.inf', f'{CATS}oem{n}.cat']
    out = ours(wanted)
    need(sorted(out) == sorted(wanted), 'installation files are missing')
    for folder, (name, inf, (n,)) in folders.items():
        need(out[f'{STORE}{folder}/{inf}'] == out[f'{INF}oem{n}.inf'] and out[f'{STORE}{folder}/{name}.cat'] == out[f'{CATS}oem{n}.cat'], folder)
        out[f'{STORE}{folder}/{name}.sys'] = made[name + '.sys']        # always the newest: Windows links it into System32\drivers
    for name in ('mochasd3', 'MochaTouchVhf', 'mochawifi', 'MochaSdio', 'mochadisp', 'mochacpu'):
        out[f'{DRV}{name}.sys'] = made[name + '.sys']
    out[DRV + 'mochadisp.dat'] = bytes(4096)
    out[TIMER] = timer()
    out['/MochaCpu/cputest.exe'] = build.pinned(build.BUILD / 'cpu-dvfs-1/cputest.exe', 'fea3bb5653701319')
    out['/MochaCpu/CPU-TEST.cmd'] = build.pinned(build.TRIAD / 'cpu-dvfs-1/CPU-TEST.cmd', 'c120cbbbf9f93374')
    for i in range(4):
        out[f'/MochaSd/SPEED-{i}.cmd'] = build.pinned(build.TRIAD / 'sd-card-1/SPEED.cmd', '9815573e2ed0ff99')
    out['/Mocha Control Center/Mocha Control Center.exe'] = center()
    return out


def timer():
    r = json.loads((ROOT / 'triad-r7/timer-ext-2/sign-receipt.json').read_text())
    return build.pinned(ROOT / r['directory'] / 'mochatmr.dll', r['drivers']['mochatmr.dll']['sha256'])


def center():
    """Mocha Control Center as GitHub builds it: without the picture that the owner chose for himself (../github/ci/programs.py)"""
    program, public = build.load('mocha_center', ROOT / 'control-center/build.py'), build.load('mocha_public', ROOT / 'github/ci/programs.py')
    with tempfile.TemporaryDirectory(dir='/dev/shm', prefix='mocha-center-') as tmp:
        here = Path(tmp) / 'control-center'
        shutil.copytree(ROOT / 'control-center', here, ignore=lambda d, names: [n for n in names if d == str(ROOT / 'control-center') and n not in ('src', 'assets', 'tests', 'tools')])
        public.empty_picture(here / 'assets/girl.png')
        for name in ('triad-r7', 'desktop'):                            # headers of the drivers
            (Path(tmp) / name).symlink_to(ROOT / name)
        program.HERE = here
        (Path(tmp) / 'work').mkdir()
        return program.link(Path(tmp) / 'work', 'arm', ['app'])['app']


def wlan_pieces(driver, firmware):
    """The WLAN driver as pieces: the firmware in one, the calibration line by line (../wifi/prepare_stock.py turns the text into what the chip takes)"""
    fw, text = firmware['fw_bcmdhd.bin'], firmware['nvram.txt']
    packed = (STOCK / 'nvram-reference.bin').read_bytes()
    a, b = driver.find(fw), driver.find(packed)
    need(a > 0 and b > 0 and driver.count(fw[:64]) == 1 and driver.count(packed[:64]) == 1, 'the WLAN driver is not built as expected')
    inside, at = [], 0
    for line in packed.split(b'\0'):
        where = text.find(b'\n' + line) + 1 if line else 0
        if line and (where or text.startswith(line)):
            inside += [['nvram.txt', where, len(line)], [None, 0, 1]]
        else:
            inside.append([None, 0, len(line) + 1])
    inside[-1][2] -= 1
    parts = sorted([(a, [['fw_bcmdhd.bin', 0, len(fw)]], len(fw)), (b, inside, len(packed))])
    out = []
    for start, pieces, n in parts:
        out += [[None, 0, start - at], *pieces]
        at = start + n
    out.append([None, 0, len(driver) - at])
    out = [p for p in out if p[2]]
    need(sum(p[2] for p in out) == len(driver), 'pieces of the WLAN driver')
    need(sum(p[2] for p in out if p[0] is None) < len(driver) - len(fw) - len(packed) * .9, 'the calibration was not found in the text')
    return out


def variant(raw, rights, contents, folders):
    """(pieces of windows.wim as [(what, bytes)], the list of the files for Windows)"""
    m = wim.Metadata(raw)
    for _, n in m.walk():                                               # wimlib writes neither to NTFS, and the card that works has neither: the hint which
        n.extra, n.attributes = b'', n.attributes & ~0x800              # catalogue has the signature of a file ($CI.CATALOGHINT), and "compressed"
    mine, dll = wim.Metadata(rights), '/Windows/System32/HalExtTegra2.dll'
    like = lambda p: mine.find({TIMER: dll, SETUP: '/Windows/Setup', SETUP + '/SetupComplete.cmd': '/Windows/Setup/State/State.ini'}.get(p, p))
    for f in sorted(folders, key=len):
        if m.find(f) is None:
            n = like(f)
            need(n is not None, f)
            m.put(f, None, n, mine.security[n.security], TIME)
    blobs = {}
    for place, data in contents.items():
        n = like(place)
        need(n is not None, place + ': whose rights should it have?')
        m.put(place, sha1(data), n, mine.security[n.security], TIME)
        blobs[sha1(data)] = data
    sizes = {**{r['sha1']: r['size'] for r in wim.resources(open(ORIGINAL, 'rb'))}, **{h: len(d) for h, d in blobs.items()}, wim.NONE: 0}
    rows = sorted((n.sha1.hex(), sizes[n.sha1], p) for p, n in m.walk() if not n.attributes & 0x410)      # no folders, no links
    return wim.layout(blobs, m.bytes(), NAME, GUID), ''.join(f'{h}\t{s}\t{p}\n' for h, s, p in rows).encode('utf-8')


def one(job):
    """One variant, in a process of its own: (parts of windows.wim, list for Windows, number of entries, SHA-256 of the facts of all files)"""
    return known(*variant(*job))


def known(parts, listing):
    with tempfile.TemporaryDirectory(dir='/dev/shm', prefix='mocha-add-') as tmp:
        tools = Path(tmp) / '程序/tools'
        tools.mkdir(parents=True)
        build.put_tools(tools)
        with open(Path(tmp) / 'windows.wim', 'wb') as f:
            f.writelines(d for _, d in parts)
        paths = lambda text: [line.split('\t', 2)[2] for line in text.decode('utf-8', 'surrogatepass').splitlines()]
        need(sorted(paths(listing)) == sorted(paths(gzip.decompress(build.hashes(tmp, Path(tmp) / 'windows.wim')))), 'wimlib finds other files')
        return parts, listing, *build.writer.listing(tmp, Path(tmp) / 'windows.wim', 1)


def make():
    say('reading the untouched image')
    m = build.modules()
    before = original(['/Windows/Boot', SYSTEM, DRIVERS, TEMPLATE])
    raw, rights = wim.metadata_of(build.WIMLIB, ORIGINAL, INDEX), wim.metadata_of(build.WIMLIB, build.OUT / 'windows.wim', 1)
    mine = ours([SYSTEM, DRIVERS])
    firmware = {n: (STOCK / n).read_bytes() for n in FIRMWARE}
    need({n: sha(d) for n, d in firmware.items()} == FIRMWARE, 'firmware')
    say('registry')
    system, plain, wlan = hives(m, before, mine)
    base = files()
    driver = '/Windows/System32/DriverStore/FileRepository/mochawlan.inf_arm_39855a0198d4d649/MochaWlan.sys'
    esp = gzip.decompress((build.OUT / 'esp.img.gz').read_bytes())
    ids = json.loads((build.OUT / 'system.json').read_text())['ids']

    say('pieces')
    store, sources = recipe.Store(), {**before, **firmware}
    boot = recipe.Sources({p: d for p, d in before.items() if p.startswith('/Windows/Boot/')}, 512)         # files begin at clusters
    boot.index = {**recipe.Sources({TEMPLATE: before[TEMPLATE]}).index, **boot.index}
    boot.files[TEMPLATE] = before[TEMPLATE]
    foreign = {}
    for data, near in ((system, SYSTEM), (plain, DRIVERS), (wlan, DRIVERS)):
        foreign[sha1(data)] = recipe.cover(data, recipe.Sources({near: before[near]}), near=near)
    foreign[sha1(base[driver])] = wlan_pieces(base[driver], firmware)
    esp_pieces = recipe.finish(esp, recipe.cover(esp, boot), store)
    for data, pieces in ((esp, esp_pieces),):
        need(recipe.make([[s, a, n] for s, a, n in pieces], {**sources, 'o': store.data}) == data, 'the boot partition does not come out')

    out = dict(format=3, name='Windows 10 15035（用你自己的原版映像做成，带驱动）', image=dict(arch='5', version='10.0.15035.0', edition='Enterprise', language='en-US'),
               sources={p: dict(bytes=len(d), sha256=sha(d)) for p, d in before.items()}, firmware={n: dict(bytes=len(d), sha256=sha(d)) for n, d in firmware.items()}, variants={}, esp=None, ids=ids)
    jobs = {}
    for key, with_wlan, uac_off in (('wlan', True, False), ('wlan+uac', True, True), ('', False, False), ('uac', False, True)):
        contents = {**base, SYSTEM: system, DRIVERS: wlan if with_wlan else plain, SETUP + '/SetupComplete.cmd': (AFTER_SETUP + (UAC_OFF if uac_off else '')).replace('\n', '\r\n').encode()}
        if not with_wlan:
            contents[driver] = NO_WLAN
        jobs[key] = (raw, rights, contents, {p.rsplit('/', 1)[0] for p in contents} - {''})
    with ProcessPoolExecutor(2) as pool:                                # two at the same time: they do not depend on each other
        done = dict(zip(jobs, pool.map(one, jobs.values())))
    say('variants are made')
    put_down(out, done, foreign, esp, esp_pieces, store, sources)


def put_down(out, done, foreign, esp, esp_pieces, store, sources):
    """Both files, from the variants. foreign: SHA-1 of a content -> its pieces, for what is not only ours"""
    first = None
    for key, (parts, listing, entries, facts) in done.items():
        whole, pieces = b''.join(d for _, d in parts), []
        for what, data in parts:
            if what in foreign:
                pieces += recipe.finish(data, foreign[what], store)
            elif first is not None and len(data) > 1 << 20:
                pieces += recipe.finish(data, recipe.cover(data, first), store)
            else:
                pieces += recipe.finish(data, [[None, 0, len(data)]] if data else [], store)
        rows = recipe.finish(listing, by_line(listing, lines), store) if first else recipe.finish(listing, [[None, 0, len(listing)]], store)
        have = {**sources, 'o': bytes(store.data)}
        need(recipe.make(pieces, have) == whole and recipe.make(rows, have) == listing, 'the pieces do not give the file')
        if first is None:                                               # the others are nearly the same
            first, at, lines = recipe.Sources({'o': have['o']}, 64), rows[0][1], {}
            for line in listing.splitlines(True):
                lines[line] = at
                at += len(line)
        result = lambda data, p: dict(bytes=len(data), sha256=sha(data), pieces=joined(p))
        out['variants'][key] = {'windows.wim': result(whole, pieces), 'files.tsv': result(listing, rows), 'entries': entries, 'listing_sha256': facts}
        say(f"  {key or '(plain)'}: {entries} files and folders, {len(whole) >> 20} MiB in {len(pieces)} pieces")
    OUT.mkdir(parents=True, exist_ok=True)
    out['esp'] = dict(bytes=len(esp), sha256=sha(esp), pieces=joined(esp_pieces))
    data = bytes(store.data)
    out['ours'] = dict(file='ours.bin.gz', bytes=len(data), sha256=sha(data))
    (OUT / 'ours.bin.gz').write_bytes(gzip.compress(data, 6, mtime=0))
    (OUT / 'additions.json').write_text(json.dumps(out, ensure_ascii=False, separators=(',', ':')) + '\n')
    say('done:', len(data) >> 10, 'KiB of ours, packed', (OUT / 'ours.bin.gz').stat().st_size >> 10, 'KiB; list', (OUT / 'additions.json').stat().st_size >> 10, 'KiB')


def cut(pieces, at, n):
    """the pieces of a part of a file; what was ours is again without a place"""
    out, p = [], 0
    for source, where, size in pieces:
        a, b = max(p, at), min(p + size, at + n)
        if a < b:
            out.append([None, 0, b - a] if source == 'o' else [source, where + (a - p if source != '0' else 0), b - a])
        p += size
    return out


def renew():
    """One file of ours changes, the timer extension. Everything else in the published files stays as it is, and that is checked."""
    plan, data, new = json.loads((OUT / 'additions.json').read_text()), gzip.decompress((OUT / 'ours.bin.gz').read_bytes()), timer()
    need(sha(data) == plan['ours']['sha256'], 'ours.bin.gz')
    sources = {**original(list(plan['sources'])), **{n: (STOCK / n).read_bytes() for n in FIRMWARE}}
    files, store, foreign, jobs = {**sources, 'o': data}, recipe.Store(), {}, {}
    esp = recipe.make(plan['esp']['pieces'], files)
    for key, v in plan['variants'].items():
        whole, listing = (recipe.make(v[n]['pieces'], files) for n in ('windows.wim', 'files.tsv'))
        need(sha(whole) == v['windows.wim']['sha256'] and sha(listing) == v['files.tsv']['sha256'], 'the files of before do not come out')
        table = wim.resources(io.BytesIO(whole))
        content = lambda r: whole[r['at']:r['at'] + r['size']]
        m, blobs = wim.Metadata(content(table[-1])), {r['sha1']: content(r) for r in table[:-1]}
        need(m.bytes() == content(table[-1]) and b''.join(d for _, d in wim.layout(blobs, m.bytes(), NAME, GUID)) == whole, 'taken apart and put together, it is another file')
        for r in table[:-1]:
            pieces = cut(v['windows.wim']['pieces'], r['at'], r['size'])
            if any(s is not None for s, _, _ in pieces):
                foreign[r['sha1']] = pieces
        old = m.find(TIMER).sha1
        need(old not in foreign and sum(n.sha1 == old for _, n in m.walk()) == 1 and old != sha1(new), 'the timer extension is not a file of its own, or it is the newest already')
        before = {p: f for p, f in wim.described(m).items()}
        m.put(TIMER, sha1(new), None, None, TIME)
        after = wim.described(m)
        need([p for p in after if after[p] != before.get(p)] == [TIMER] and len(after) == len(before), 'more than one file changed')
        rows = [line.split('\t', 2) for line in listing.decode('utf-8').splitlines()]
        rows = sorted((sha1(new).hex(), len(new), p) if p == TIMER else (h, int(n), p) for h, n, p in rows)
        need(sum(p == TIMER for _, _, p in rows) == 1, 'list')
        jobs[key] = wim.layout({sha1(new) if h == old else h: new if h == old else d for h, d in blobs.items()}, m.bytes(), NAME, GUID), ''.join(f'{h}\t{n}\t{p}\n' for h, n, p in rows).encode()
    with ProcessPoolExecutor(2) as pool:
        done = dict(zip(jobs, pool.map(known, *zip(*jobs.values()))))
    need(all(done[k][2] == plan['variants'][k]['entries'] for k in done), 'number of files')
    esp_pieces = recipe.finish(esp, cut(plan['esp']['pieces'], 0, len(esp)), store)
    put_down({**plan, 'variants': {}}, done, foreign, esp, esp_pieces, store, sources)


def check():
    """What is published gives all variants, and there is nothing in it that belongs to others or to the owner of the tablet."""
    text = (OUT / 'additions.json').read_text()
    plan, data = json.loads(text), gzip.decompress((OUT / 'ours.bin.gz').read_bytes())
    need(len(data) == plan['ours']['bytes'] and sha(data) == plan['ours']['sha256'], 'ours.bin.gz')
    files = {**original(list(plan['sources'])), **{n: (STOCK / n).read_bytes() for n in FIRMWARE}, 'o': data}
    for n, x in {**plan['sources'], **plan['firmware']}.items():
        need(len(files[n]) == x['bytes'] and sha(files[n]) == x['sha256'], n)
    wants = [('esp', plan['esp']), *((f'{k or "plain"} {n}', v[n]) for k, v in plan['variants'].items() for n in ('windows.wim', 'files.tsv'))]
    for name, x in wants:
        made = recipe.make(x['pieces'], files)
        need(len(made) == x['bytes'] and sha(made) == x['sha256'], name + ' does not come out')
    say(len(wants), 'files come out as they should')

    del files['o']
    at, runs = 0, []
    for source, where, n in recipe.cover(data, recipe.Sources(files)):
        if source not in (None, '0') and len(set(data[at:at + n])) >= 16:                          # not patterns like 00 00 FF FF
            runs.append((n, at, source, where))
        at += n
    runs.sort(reverse=True)
    # Up to about 1 KiB is a routine of the compiler's library (memcpy and the like) that every program built with it has in it.
    code = [r for r in runs if r[2].endswith(('.efi', '.dll'))]
    rest = [r for r in runs if r not in code]
    say(f'in common with files of others: {sum(r[0] for r in runs) >> 10} KiB of {len(data) >> 10}; the longest: code {code[0][0] if code else 0}, else {rest[0][0] if rest else 0} bytes')
    for n, where, source, there in (code[:3] + rest[:12]):
        say('  ', n, where, source, there, data[where:where + 24])
    need(not code or code[0][0] < 1200, 'code of others')
    need(not rest or rest[0][0] < 200, 'content of others')

    private = build.load('mocha_export', ROOT / 'github/export.py')
    words = [private.SERIAL, *private.WORDS.read_text().split(), Path.home().name]
    for w in {w.lower() for w in words}:
        for form in (w.encode(), w.encode('utf-16-le')):
            need(form not in data.lower(), 'a private word is in ours.bin.gz')
        need(w not in text.lower(), 'a private word is in additions.json')
    say('no private words')


def by_line(text, lines):
    """pieces of a text whose lines are nearly all in the store already; lines: line -> place"""
    return joined([['o', lines[x], len(x)] if x in lines else [None, 0, len(x)] for x in text.splitlines(True)])


def joined(pieces):
    """neighbours that go on where the last one ended become one"""
    out = []
    for s, at, n in pieces:
        if out and out[-1][0] == s and (s in ('0', None) or out[-1][1] + out[-1][2] == at):
            out[-1][2] += n
        elif n:
            out.append([s, 0 if s in ('0', None) else at, n])
    return out


def main():
    cli = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    cli.add_argument('what', choices=('make', 'renew', 'check'))
    a = cli.parse_args()
    dict(make=make, renew=renew, check=check)[a.what]()


if __name__ == '__main__':
    main()
