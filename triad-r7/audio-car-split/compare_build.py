"""Strict comparison of private MSVC ARM link outputs. Never modify either input."""
from hashlib import sha256
from itertools import groupby
import json
from pathlib import Path
import re
import struct
import tempfile

SYS = 'unsigned/MochaAud.sys'
INF = 'unsigned/MochaAud.inf'
PROBE = 'FILTERS.EXE'
MAP = 'MochaAud.map'
BUILD = 'build.json'
LAYOUT = 'arm-layout.json'
FILTER = 'objects/filters.obj'


def need(test, message):
    if not test:
        raise ValueError(message)


def sha(data):
    return sha256(data).hexdigest()


def identical(a, b, label):
    if a != b:
        first = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
        raise ValueError(f'{label} differs at byte {first:#x}: {a[first:first+16]!r} != {b[first:first+16]!r}; '
                         f'lengths {len(a)}/{len(b)}, SHA-256 {sha(a)}/{sha(b)}')


PUBLIC = b'  Address         Publics by Value              Rva+Base       Lib:Object'
STATIC = b' Static symbols'
ENTRY = re.compile(rb' entry point at +[0-9A-Fa-f]{4}:[0-9A-Fa-f]{8}')
# Some guard pseudo-symbols have a nine-digit VA. Include that full field in the run key.
ROW = re.compile(rb' +([0-9A-Fa-f]{4}:[0-9A-Fa-f]{8}) +\S+ +([0-9A-Fa-f]{8,}) +(?:f +)?(?:i +)?\S+ *')


def map_rows(raw):
    lines = raw.splitlines(keepends=True)
    canonical = lines.copy()
    keys = []
    transitions = []
    block = None
    for line in lines:
        text = line.removesuffix(b'\n').removesuffix(b'\r')
        if text == PUBLIC:
            transitions.append('public'); block = 'public'
        elif ENTRY.fullmatch(text):
            transitions.append('entry'); block = None
        elif text == STATIC:
            transitions.append('static'); block = 'static'
        elif block and (m := ROW.fullmatch(text)):
            keys.append((block, *m.groups()))
            continue
        # Headers, entry point, section tables, blank or unrecognized lines are immovable barriers.
        keys.append(None)
    need(transitions == ['public', 'entry', 'static'], f'unexpected link map boundaries: {transitions}')
    runs = {}
    for key, run in groupby(enumerate(keys), key=lambda pair: pair[1]):
        if key is None:
            continue
        indices = [i for i, _ in run]
        a, b = indices[0], indices[-1]+1
        if b-a > 1:
            runs[(a, b)] = (key[0], key[1].decode(), key[2].decode())
            canonical[a:b] = sorted(lines[a:b])  # sort *whole* rows, including flags, owner and line ending
    return lines, canonical, runs


def compare_maps(a, b):
    old, normalized, runs = map_rows(a)
    new, candidate, _ = map_rows(b)
    if normalized != candidate:
        count = max(len(normalized), len(candidate))
        changed = [i for i in range(count) if normalized[i:i+1] != candidate[i:i+1]]
        def show(rows, i):
            return repr(rows[i]) if i < len(rows) else '<EOF>'
        details = '\n'.join(f'  line {i+1}: {show(normalized, i)} != {show(candidate, i)}' for i in changed[:8])
        raise ValueError(f'non-permutation map differences at {len(changed)} canonical lines; '
                         f'raw line counts {len(old)}/{len(new)}, SHA-256 {sha(a)}/{sha(b)}:\n{details}')
    changes = [dict(block=k, section_offset=s, preferred_va=v, first_line=i+1, last_line=j)
               for (i, j), (k, s, v) in runs.items() if old[i:j] != new[i:j]]
    need((a == b) == (not changes), 'unaccounted raw map difference')
    return dict(frozen_sha256=sha(a), rebuilt_sha256=sha(b), raw_equal=a == b, rows=len(old),
                permuted_runs=changes)


def object_identity(raw, filename):
    """Mask the COFF timestamp and only the private path token in the S_OBJNAME CodeView record."""
    machine, count, timestamp, _, _, opt, _ = struct.unpack_from('<HHIIIHH', raw)
    need(machine == 0x1c4 and opt == 0 and 0 < count < 1024 and len(raw) >= 20+40*count,
         'not a regular ARMNT COFF object: ' + filename)
    sections = {}
    for i in range(count):
        name, _, _, size, ptr, _, _, _, _, flags = struct.unpack_from('<8sIIIIIIHHI', raw, 20+40*i)
        if name.rstrip(b'\0') in (b'.debug$S', b'.chks64'):
            need(name not in sections and 20+40*count <= ptr <= len(raw)-size, 'bad COFF metadata section')
            sections[name] = (i, ptr, size, flags)
    idx, off, size, flags = sections[b'.debug$S']
    _, checks, nbytes, checkflags = sections[b'.chks64\0']
    need(flags == 0x42100040 and checkflags == 0xa00 and nbytes == 8*count and size >= 20,
         'unexpected debug/checksum section characteristics: ' + filename)
    signature, subsection, payload, record_size, kind, signature2 = struct.unpack_from('<IIIHHI', raw, off)
    need((signature, subsection, kind, signature2) == (4, 0xf1, 0x1101, 0) and
         12+payload <= size and 6 < record_size <= payload-2, 'invalid CodeView S_OBJNAME: ' + filename)
    start = off+20
    path = raw[start:off+14+record_size]
    m = re.fullmatch(rb'[^\x00]+\\\.split-link-([a-z0-9_]{8})\\compiler\\' + re.escape(filename.encode()) + rb'\x00', path)
    need(m, 'unexpected CodeView private object name: ' + repr(path))
    token = m.group(1)
    checksum = raw[checks+idx*8:checks+(idx+1)*8]
    normalized = bytearray(raw)
    normalized[4:8] = bytes(4)
    normalized[start+m.start(1):start+m.end(1)] = bytes(len(token))
    # This table contains one eight-byte slot per COFF section. Only the .debug$S slot may vary.
    normalized[checks+idx*8:checks+(idx+1)*8] = bytes(8)
    return bytes(normalized), token, checksum, timestamp


def compare_object(a, b, name):
    left, ltoken, lsum, _ = object_identity(a, name)
    right, rtoken, rsum, _ = object_identity(b, name)
    identical(left, right, name + ' beyond permitted COFF metadata')
    need(ltoken != rtoken or lsum == rsum, name + ' debug checksum changed for identical CodeView bytes')


def checked_manifest(files):
    def unique(pairs):
        result = {}
        for k, v in pairs:
            need(k not in result, 'duplicate manifest key: ' + k)
            result[k] = v
        return result
    data = files[BUILD]
    report = json.loads(data, object_pairs_hook=unique)
    probe = report['filter_probe']
    for name, expected in ((SYS, report['sys_sha256']), (MAP, report['map_sha256']),
                           (PROBE, probe['sha256']), (FILTER, probe['shared_filter_object_sha256'])):
        actual = sha(files[name])
        need(actual == expected, f'{name} SHA-256 {actual} does not match its own manifest {expected}')
    # Compare all other manifest bytes, not just selected fields. Each allowed field was checked above.
    for k, d in (('map_sha256', report['map_sha256']), ('shared_filter_object_sha256', probe['shared_filter_object_sha256'])):
        field = rb'(?m)^([ \t]*"' + k.encode() + rb'"[ \t]*:[ \t]*")' + d.encode() + rb'(")'
        data, count = re.subn(field, lambda m: m[1] + b'0'*64 + m[2], data)
        need(count == 1, 'expected exactly one manifest digest for ' + k)
    return report, data


def read_files(folder):
    files = {}
    for p in folder.rglob('*'):
        need(not p.is_symlink() and (p.is_dir() or p.is_file()), 'unexpected artifact path: ' + str(p))
        if p.is_file():
            files[p.relative_to(folder).as_posix()] = p.read_bytes()
    return files


def checked_files(folder, files=None):
    if files is None:
        files = read_files(folder)
    report, manifest = checked_manifest(files)
    objects = {'objects/' + Path(p).stem + '.obj' for p in report['sources'] if p.endswith(('.c', '.cpp'))}
    expected = {SYS, INF, MAP, LAYOUT, BUILD, PROBE} | objects
    need(files.keys() == expected, f'{folder} artifact inventory: {sorted(set(files) ^ expected)}')
    return files, manifest, objects


def compare_links(frozen, rebuilt, *, evidence_root=None):
    a = read_files(frozen)
    b = read_files(rebuilt)
    evidence = None
    if a[MAP] != b[MAP] and evidence_root is not None:
        evidence = Path(tempfile.mkdtemp(prefix='split-map-evidence-', dir=evidence_root))
        for side, files in [('frozen', a), ('rebuilt', b)]:
            for name in (MAP, BUILD):
                (evidence / (side + '-' + name)).write_bytes(files[name])
        print('Private raw map evidence:', evidence, flush=True)
    _, ma, objects = checked_files(frozen, a)
    _, mb, other = checked_files(rebuilt, b)
    identical(ma, mb, BUILD + ' outside the two verified per-build digests')
    need(objects == other, 'different COFF object inventories: ' + repr(objects ^ other))
    for name in (SYS, PROBE, INF, LAYOUT):
        identical(a[name], b[name], name)
    for name in sorted(objects):
        compare_object(a[name], b[name], Path(name).name)
    maps = compare_maps(a[MAP], b[MAP])
    return dict(exact={n:sha(a[n]) for n in (SYS, PROBE, INF, LAYOUT)}, map=maps, objects=len(objects),
                filter_object_sha256=[sha(a[FILTER]), sha(b[FILTER])],
                manifest_sha256=[sha(a[BUILD]), sha(b[BUILD])],
                raw_map_evidence=evidence.name if evidence else None)
