#!/usr/bin/python3 -B
"""Compile the complete original/projected audio clients to RS5 ARMNT COFF only."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import shlex
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
VERIFY = 'touch-platform/verify_wdk.py'
COMPILER = 'desktop/.build/tools/usr/bin/clang-18'
MANIFEST = '.deps/wdk-rs5/manifest.json'
S = 'audio-speaker/'
TEGRA, BOARD, CODEC, PRIVATE = [S + n for n in ('tegra.c', 'board.c', 'codec.c', 'mocha_speaker.h')]
PUBLIC = 'audio-windows/board.h'
LOCAL = {TEGRA: 'f20b8a6065b7d64d1ec661bb6b1eed8819174ab4eefb971a31bdf42357fc1f8c',
         BOARD: '448a1e64501ecc7dbba9105bd7a0dab34421e9e1cf0717f689f4cd5a0acbe3af',
         CODEC: 'd8c1a99e36745bd9e9d9921fc64aa8bb93d7cd070ac54d096216a55a57d82155',
         PRIVATE: '2d6df821e8ca7a3438c0c292349144116dac3d5e56e1a73c320134eb6b1523ce',
         PUBLIC: 'aae405c12371fe3a4d2169d50f354d4983ac7ba72a12f6e57b6b2fca9bdb043a',
         S+'ring.h': 'a377db8cc1a28703772ec6b854c51e7ca62fc8d161c59dcbee17796946576f92',
         S+'profiles.h': '560b4ced23921e3bfab04405b1b10739c1ceeffbdfc0602755758e13f1139738'}
TOOL_PINS = {VERIFY: '8b8be851ad704b83261268f10671982306084d1caa8a120ac1e6d9d2363ff9e0',
             COMPILER: '8ef402d453d1ba4902e4ee0f0f847f6cfa01400c95aa43c24e97818b9c0e3f45',
             MANIFEST: 'f50c9fdf176e25570b0ef351a6f14d74f4beeaec692c966f02cd13740d46d28f'}
TARGET = 'thumbv7-pc-windows-msvc'
# Keep the actual helper/caller boundaries observable. No shipping-codegen equivalence.
FLAGS = ['-target', TARGET, '-fms-extensions', '-fms-compatibility-version=19.15',
         '-std=c11', '-ffreestanding', '-nostdinc', '-D_ARM_=1', '-D_KERNEL_MODE=1',
         '-D_WIN32_WINNT=0x0a00', '-DNTDDI_VERSION=0x0a000003', '-Os', '-fno-inline',
         '-fno-optimize-sibling-calls', '-ffunction-sections', '-fdata-sections',
         '-mno-incremental-linker-compatible', '-fno-addrsig', '-Werror=implicit-function-declaration',
         '-Werror=incompatible-pointer-types']
WITH = 'MochaWithAudioDma'
STATUS, SET, CLEAR = ['MochaAudioDma'+n for n in ('OutOfReset','ClockOn','ResetOut')]
API = {WITH, STATUS, SET, CLEAR}
AVAILABLE, ON = 'MochaSocAvailable', 'MochaSocOn'
AH, OH = 'AudioAvailableHeld', 'AudioOnHeld'
MOV32T, BRANCH24T = 0x11, 0x14
DIS = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(raw):
    return sha256(raw).hexdigest()


def pinned(name, expected):
    data = (ROOT/name).read_bytes()
    need(digest(data) == expected, 'input hash differs: '+name)
    return data


class Coff:
    """Classic, zero-timestamp ARMNT COFF; symbol-defined, per-function sections."""
    def __init__(self, raw):
        self.raw = raw
        machine, n, stamp, off, count, opt, flags = struct.unpack_from('<HHIIIHH', raw)
        need((machine, stamp, opt) == (0x1c4, 0, 0) and not flags & 2 and n, 'not reproducible relocatable ARMNT COFF')
        strings = raw[off+18*count:]
        need(len(strings) == int.from_bytes(strings[:4], 'little'), 'bad COFF string table length')
        names = {}; self.syms = {}; self.undefined = set(); self.functions = set(); i = 0
        while i < count:
            name, value, sec, typ, storage, aux = struct.unpack_from('<8sIhHBB', raw, off+18*i)
            if name[:4] == bytes(4):
                p = int.from_bytes(name[4:], 'little'); need(4 <= p < len(strings), 'bad COFF string reference')
                name = strings[p:strings.index(0, p)]
            name = name.rstrip(bytes(1)).decode('ascii'); names[i] = name
            if not name.startswith('.') and storage in (2, 3):
                need(name not in self.syms, 'ambiguous COFF symbol: '+name)
                self.syms[name] = (sec, value, typ, storage)
                if storage == 2 and sec == 0: self.undefined.add(name)
                if sec > 0 and typ == 0x20: self.functions.add(name)
            i += aux+1
        need(i == count, 'bad COFF auxiliary count')
        self.sections = {}
        for i in range(n):
            h = 20+40*i; size, pos, rel = struct.unpack_from('<III', raw, h+16)
            nr, = struct.unpack_from('<H', raw, h+32); chars, = struct.unpack_from('<I', raw, h+36)
            records = []
            for j in range(nr):
                at, idx, kind = struct.unpack_from('<IIH', raw, rel+10*j)
                need(at < size and idx in names, 'invalid COFF relocation')
                records.append((at, kind, names[idx]))
            self.sections[i+1] = (raw[pos:pos+size] if pos else b'', records, chars)

    def body(self, name, code=True):
        sec, val, typ, storage = self.syms[name]
        need(val == 0 and sec > 0 and (typ == 0x20) == code, 'not a dedicated symbol section: '+name)
        raw, refs, flags = self.sections[sec]
        need(bool(flags & 0x20000000) == code and raw, 'incorrect section flags: '+name)
        if code:
            need([f for f in self.functions if self.syms[f][0] == sec] == [name], 'merged function: '+name)
        return raw, refs

    def branches(self, name):
        return Counter(target for _, kind, target in self.body(name)[1] if kind == BRANCH24T)

    def edge(self, caller, kind, target):
        raw, refs = self.body(caller)
        hits = [at for at, typ, dest in refs if (typ, dest) == (kind, target)]
        need(len(hits) == 1, 'expected one relocation: '+caller+' -> '+target)
        at, = hits
        code = list(DIS.disasm(raw[at:at+(4 if kind == BRANCH24T else 8)], at))
        need([i.mnemonic for i in code] == (['bl'] if kind == BRANCH24T else ['movw','movt']), 'not a call/address: '+target)
        return dict(caller=caller, section_offset=hex(at), target=target,
                    kind='BRANCH24T' if kind == BRANCH24T else 'MOV32T',
                    thumb_bytes=b''.join(i.bytes for i in code).hex())


def record_layout(output, name):
    # Clang's AST record dump from this complete TU, not a shadow struct.
    m = re.search(r'^ *0 \| '+name+r'\n(.*?)^ *\| \[sizeof=(\d+), align=(\d+)\]', output, re.M|re.S)
    need(m, 'missing target record layout: '+name)
    entries = re.findall(r'^ *(\d+) \|   (\S[^\n]*?) (\w+)$', m[1], re.M)
    need(entries and len({n for _,_,n in entries}) == len(entries), 'invalid direct members: '+name)
    return dict(size=int(m[2]), align=int(m[3]), fields={n:[int(off),ty] for off,ty,n in entries})


def compile_one(k, manifest, vfs, folder, sources, name, candidate):
    path = S+name+'.c'
    env = {'LC_ALL':'C', 'PATH':'/usr/bin:/bin', 'TMPDIR':str(folder),
           'LD_LIBRARY_PATH':':'.join(str(k['LLVM']/d) for d in ('lib/x86_64-linux-gnu','lib/llvm-18/lib'))}
    cmd = [ROOT/COMPILER, *FLAGS, '-ivfsoverlay', vfs,
           *[a for d in k['INCLUDES'] for a in ('-isystem', k['KIT']/d)],
           '-Xclang', '-fdump-record-layouts', '-MD', '-MF', name+'.d', '-c', path, '-o', name+'.obj']
    result = subprocess.run(cmd, cwd=folder, env=env, check=True, capture_output=True, text=True, timeout=90)
    depfile = (folder/(name+'.d')).read_text().partition(':')[2].replace('\\\n', ' ')
    local = set(); headers = {}
    for item in shlex.split(depfile):
        f = (folder/item).resolve()
        if f.is_relative_to(folder):
            rel = f.relative_to(folder).as_posix()
            need(rel in sources and f.read_bytes() == sources[rel], 'unbound local include: '+rel); local.add(rel)
        else:
            need(f.is_relative_to(k['KIT']), 'non-kit include: '+str(f))
            rel = f.relative_to(k['KIT']).as_posix(); h = digest(f.read_bytes())
            need(h == manifest[rel]['sha256'], 'header not pinned: '+rel); headers[rel] = h
    needed = {path, S+'apbdma.h', S+'car_private.h'} if name == 'apbdma' else {path, PRIVATE, PUBLIC}
    if name == 'board': needed.add(S+'ring.h')
    if name == 'codec': needed.add(S+'profiles.h')
    if candidate: needed.add(S+'apbdma.h')
    need(needed == local, 'local header provenance: '+str(sorted(local ^ needed)))
    if name != 'apbdma':
        essential = {'ntddk.h','wdm.h'} | ({'ntifs.h'} if name == 'board' else set())
        need(essential <= {Path(f).name.lower() for f in headers}, 'missing WDM include: '+name)
    obj = Coff((folder/(name+'.obj')).read_bytes()); layout = {}
    for rec in (['MOCHA_BOARD'] if name != 'apbdma' else []) + (['MOCHA_DMA_ROUTE'] if candidate else []):
        layout[rec] = record_layout(result.stdout, rec)
    evidence = dict(bytes=len(obj.raw), sha256=digest(obj.raw), local_deps=sorted(local),
                    kit_header_count=len(headers), defined_functions=len(obj.functions), undefined=sorted(obj.undefined))
    return obj, layout, headers, evidence


def compare_objects(objects, layouts):
    before = objects['original']; after = objects['candidate']; old = before['tegra']; new = after['tegra']
    need(not old.undefined & API and new.undefined-old.undefined == API and old.undefined <= new.undefined,
         'unexpected candidate external dependency delta')
    provider = after['apbdma']; public = {f for f in provider.functions if provider.syms[f][3] == 2}
    need(public == API and not provider.undefined, 'provider helper object does not define the exact four APIs')
    need(new.functions == old.functions | {AH,OH} and all(new.syms[n][3] == 3 for n in (AH,OH)), 'callback symbol scopes')
    edges = [new.edge(fn, MOV32T, cb) for fn,cb in ((AVAILABLE,AH),(ON,OH))]
    edges += [new.edge(fn, BRANCH24T, api) for fn,api in ((AVAILABLE,WITH),(ON,WITH),(AH,STATUS),(OH,SET),(OH,CLEAR),(OH,AH))]
    external_calls = [r for r in edges if r['target'] in API]
    all_refs = [(f,at,kind,t) for f in new.functions for at,kind,t in new.body(f)[1] if t in API]
    need(len(all_refs) == len(external_calls) == 5, 'extra candidate API references')
    need(new.branches(AH)+Counter(Reg=2) == old.branches(AVAILABLE)+Counter({STATUS:1}), 'status-read rewrite')
    need(new.branches(OH)+Counter({'Put':2,AVAILABLE:1}) == old.branches(ON)+Counter({AH:1,SET:1,CLEAR:1}), 'alias-store rewrite')
    for n in old.functions-{ON,AVAILABLE}:
        need(old.body(n) == new.body(n), 'unrelated tegra function changed: '+n)
    board0, board1 = before['board'], after['board']; start='MochaBoardOpen'; mapper='MapResources'
    need(board0.functions == board1.functions and board0.undefined == board1.undefined, 'board symbols changed')
    for n in board0.functions-{start}:
        need(board0.body(n) == board1.body(n), 'unrelated board function changed: '+n)
    need(before['codec'].raw == after['codec'].raw, 'unchanged codec is not byte-identical')
    body, refs = board1.body(mapper); table, rt = board1.body('resources',False)
    need(board0.body('resources',False) == (table,rt) and not rt and len(table) == 13*8 and
         struct.unpack_from('<II',table) == (0x60006000,0x500), 'changed resource table')
    map_edges = [board1.edge(start,BRANCH24T,mapper),board1.edge(mapper,MOV32T,'resources'),
                 board1.edge(mapper,MOV32T,'__imp_MmMapIoSpace')]
    need(len(refs) == 2, 'unexpected mapper relocation')
    consumers = [board1.edge('MochaBoardState',BRANCH24T,f) for f in (AVAILABLE,ON)]
    l0,l1 = [layouts[k]['tegra']['MOCHA_BOARD'] for k in ('original','candidate')]
    for phase, board_layout in (('original',l0),('candidate',l1)):
        need(all(layouts[phase][f]['MOCHA_BOARD'] == board_layout for f in ('board','tegra','codec')), 'inconsistent full-TU MOCHA_BOARD layout')
    fields = l1['fields'].copy(); at, ty = fields.pop('DmaRoute')
    need(fields == l0['fields'] and list(l1['fields'])[-1] == 'DmaRoute' and ty == 'MOCHA_DMA_ROUTE' and
         l0['align'] == l1['align'] == 8 and at == fields['progressBytes'][0]+4, 'not an append to the original layout')
    route = layouts['candidate']['apbdma']['MOCHA_DMA_ROUTE']
    need(all(d['MOCHA_DMA_ROUTE'] == route for d in layouts['candidate'].values()) and
         route['size'] == 16 and route['align'] == 4 and [v[0] for v in route['fields'].values()] == [0,4,8,12] and
         at+route['size'] <= l1['size'] and l1['size']-l0['size'] == 16, 'inconsistent route layout')
    # Verify the allocator TU emits the new sizeof, not merely that the header changed.
    orig, oldrefs = board0.body(start); cand, newrefs = board1.body(start)
    need(oldrefs == newrefs and len(orig)==len(cand), 'board-open code changed beyond sizes')
    o, c = list(DIS.disasm(orig,0)), list(DIS.disasm(cand,0))
    need(len(o)==len(c) and sum(i.size for i in o)==len(orig) and sum(i.size for i in c)==len(cand),'partial board-open decode')
    diff=[]
    for a,b in zip(o,c):
        if a.bytes == b.bytes: continue
        need((a.address,a.mnemonic) == (b.address,b.mnemonic) and a.mnemonic.startswith('mov') and
             a.op_str.split(', ')[0] == b.op_str.split(', ')[0] and
             int(a.op_str.split('#')[-1],0)==l0['size'] and int(b.op_str.split('#')[-1],0)==l1['size'], 'not a sizeof-only change in BoardOpen')
        diff.append(dict(offset=hex(a.address),before=a.mnemonic+' '+a.op_str,after=b.mnemonic+' '+b.op_str))
    need(diff, 'board-open allocator still uses original size')
    alloc_refs = [board1.edge(start, MOV32T, '__imp_ExAllocatePoolWithTag'),board1.edge(start,BRANCH24T,'memset')]
    return dict(rewritten_calls=edges, board_consumer_calls=consumers, provider_definitions=sorted(public),
                unchanged=dict(other_tegra_functions=len(old.functions)-2, other_board_functions=len(board0.functions)-1,
                               entire_codec_obj=True),
                mapper=dict(symbol=mapper, identical_code_and_relocations=True, bytes=len(body), sha256=digest(body),
                            refs=map_edges, table_bytes=len(table), table_sha256=digest(table),
                            raw_base_lengths=[[hex(a),hex(n)] for a,n in struct.iter_unpack('<II',table)]),
                layout=dict(three_full_clients=['board','codec','tegra'], original_size=l0['size'],candidate_size=l1['size'],
                            board_align=l1['align'], original_members_preserved=fields, route_offset=at,
                            old_tail_padding_reused=l0['size']-at, route=route,all_four_route_layouts_equal=True,
                            board_open_size_changes=diff,board_open_alloc_zero_relocations=alloc_refs))


def measure(workdir: Path) -> dict:
    """Read and compile offline; remove the private scratch tree on every exit path."""
    for p,h in TOOL_PINS.items(): pinned(p,h)
    kit = runpy.run_path(str(ROOT/VERIFY)); nkit = kit['verified_inputs']()
    manifest = json.loads((ROOT/MANIFEST).read_bytes())['files']
    need(kit['KIT']/ 'manifest.json' == ROOT/MANIFEST and kit['LLVM']/'bin/clang-18' == ROOT/COMPILER and
         nkit == len(manifest) == 858, 'unexpected WDK input set')
    original = {k:pinned(k,v) for k,v in LOCAL.items()}
    projection = runpy.run_path(str(HERE/'overlay.py'))
    old,new,header = (v.encode('utf-8') for v in projection['project']())
    need(old == original[TEGRA] and new != old and header != original[PRIVATE], 'not the original/projected complete TU pair')
    candidate = {**original, TEGRA:new, PRIVATE:header}
    for n in ('apbdma.h','apbdma.c','car_private.h'): candidate[S+n] = (HERE/n).read_bytes()
    objects={}; layouts={}; headers={}; evidence={}
    with TemporaryDirectory(dir=workdir, prefix='audio-car-rs5-') as work:
        w = Path(work).resolve(); vfs = kit['header_overlay'](kit['KIT'],w)
        for phase, files in (('original',original),('candidate',candidate)):
            folder=w/phase
            for path,data in files.items():
                out=folder/path; out.parent.mkdir(parents=True,exist_ok=True); out.write_bytes(data)
            objects[phase]={}; layouts[phase]={}; evidence[phase]={}
            for name in ('board','tegra','codec')+(('apbdma',) if phase=='candidate' else ()):
                obj, ly, deps, ev = compile_one(kit,manifest,vfs,folder,files,name,phase=='candidate')
                objects[phase][name]=obj; layouts[phase][name]=ly; evidence[phase][name]=ev; headers.update(deps)
    checked = compare_objects(objects,layouts)
    return dict(schema='mocha.audio-car-armnt-wdk/1', target=TARGET, compiler=COMPILER, tool_sha256=TOOL_PINS,
                wdk_version='10.0.17763.0 (RS5)', ntddi_macro='0x0a000003', compile_flags=FLAGS,
                kit_files_verified=nkit, actual_kit_headers=len(headers), kit_header_sha256=dict(sorted(headers.items())),
                original_sha256=LOCAL, overlay_sha256=digest((HERE/'overlay.py').read_bytes()),
                candidate_sha256={p:digest(b) for p,b in sorted(candidate.items())}, objects=evidence, **checked,
                counts=dict(armnt_objects=7, full_client_compiles=6, helper_definitions=4, rewritten_external_calls=5,
                            callback_address_relocations=2, intra_held_preflight_calls=1),
                limits=['Unlinked ARMNT COFF produced by Clang using real RS5 headers; NTDDI is a compile macro, not 15035 ABI, import or runtime verification.',
                        'Separate function sections and no inlining make relocations inspectable. Object instruction offsets are not RVAs in the field driver.',
                        'All client TUs agree only when rebuilt against the same projected header. The old allocation is too small; mixed binaries are not compatible.',
                        'No board-owner implementation publishes a live route in this projection. No successful PnP handoff, power/rundown behavior, hardware operation, loadable image, installation or signing is demonstrated.'])


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__); p.add_argument('--check',action='store_true', help='run all checks (default)')
    p.add_argument('--json',action='store_true'); args=p.parse_args()
    with TemporaryDirectory(prefix='mocha-car-wdk-') as d: report=measure(Path(d))
    if args.json: print(json.dumps(report,indent=2,sort_keys=True))
    else:
        l=report['layout']
        print(f"PASS: 7 RS5 ARMNT COFF objects, 5 helper calls, unchanged mapper; board {l['original_size']} -> {l['candidate_size']} bytes, route at {l['route_offset']}. No link or device.")
