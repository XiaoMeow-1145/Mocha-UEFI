"""Read-only replay of NATIVE.TXT from the ARM32 WinPE 15035 load witness.

No host or guest I/O. RCs are command outcomes, not substitutes for the two
class-11 snapshots. A verdict describes the sampled run, not signer identity,
DriverEntry, PnP binding, deployment permission, or later residency.
"""
import re
from dataclasses import dataclass
from urllib.parse import unquote_to_bytes


_REQUIRED = {
    'PRE_OBS_RC': 0, 'POST_OBS_RC': 0, 'SC_PRE_RC': 1060, 'DEST_PREEXIST': 0,
    'ROOT_RC': 0, 'PUBLISHER_RC': 0, 'ROOT_LOOKUP_RC': 0, 'PUBLISHER_LOOKUP_RC': 0,
    'COPY_RC': 0, 'HASH_RC': 0, 'SC_CREATE_RC': 0, 'SC_START_RC': None,
    'SC_QUERY_RC': 0, 'WITNESS_RC': 0,
}
_SECTIONS = ('BEFORE', 'HASH', 'AFTER')
# The runner may also frame a separate signing probe. Its diagnostics cannot
# stand in for the outer WITNESS_RC or any load observer/hash field.
_MARKERS = {kind+'_'+name: (kind, name) for kind in ('BEGIN', 'END')
            for name in (*_SECTIONS, 'WITNESS')}
_NAMES = {'target': 'mochasd3.sys', 'control': 'ntoskrnl.exe'}
_U32_MAX = 0xffffffff
_MAX_MODULES = 4096                            # observer's ARM32 class-11 bound
_SHA = re.compile(r'[0-9a-fA-F]{64}')
_UINT = re.compile(r'[0-9]{1,10}')
_ROW = re.compile(r'module role=(target|control) basename=(mochasd3\.sys|ntoskrnl\.exe) '
                  r'size_of_image=(NA|[0-9]{1,10}) path_pct=(\S+)')
_SUM = re.compile(r'summary total=([0-9]{1,10}) target_matches=([0-9]{1,10}) '
                  r'control_matches=([0-9]{1,10})')
_CI = re.compile(r'ci class=103 ntstatus=0x00000000 flags=0x([0-9A-F]{8})')
_WIRE_SAFE = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-:/\\'
# Fixed WinPE X: aliases only. No host path semantics, dot resolution, suffix
# matching, expansion of environment variables or blind stripping of prefixes.
_ROOTS = (b'\\systemroot', b'x:\\windows', b'\\??\\x:\\windows',
          b'\\\\?\\x:\\windows', b'\\dosdevices\\x:\\windows')
_PATHS = {role: {root+suffix for root in _ROOTS} for role, suffix in (
    ('target', b'\\system32\\drivers\\mochasd3.sys'), ('control', b'\\system32\\ntoskrnl.exe'))}


def _require(test, reason):
    if not test:
        raise ValueError(reason)


def _u32(field, name):
    _require(_UINT.fullmatch(field), 'invalid unsigned decimal '+name)
    n = int(field)
    _require(n <= _U32_MAX, name+' exceeds ULONG')
    return n


def _envelope(lines):
    if isinstance(lines, str):
        lines = lines.split('\n')
    blocks, rc, active = {}, {}, None
    for raw in lines:
        _require(isinstance(raw, str), 'expected decoded text lines')
        line = raw.removesuffix('\n').removesuffix('\r')
        _require(not any(c in line for c in ('\r', '\n', '\0')), 'embedded line break or NUL')
        # cmd redirection may pad an echo with blanks; the C payload is exact.
        tag = line.strip(' \t')
        word = re.match(r'[A-Z][A-Z_0-9]*', tag)
        name = word[0] if word else None
        if name in _MARKERS:
            _require(tag == name, 'malformed delimiter '+name)
            kind, section = _MARKERS[name]
            if kind == 'BEGIN':
                _require(active is None and section not in blocks, 'nested or duplicate '+name)
                _require(section != 'AFTER' or 'BEFORE' in blocks, 'AFTER precedes BEFORE')
                active = section
                blocks[section] = []
            else:
                _require(active == section, 'out-of-order '+name)
                active = None
        elif name in _REQUIRED:
            _require(active is None and name not in rc, 'misplaced or duplicate '+name)
            _require(tag.startswith(name+'='), 'malformed '+name)
            rc[name] = _u32(tag[len(name)+1:], name)
        elif active is not None:
            blocks[active].append(line)
        else:
            _require(not tag.startswith(('observer=', 'os ntstatus=', 'ci class=', 'modules class=',
                                         'module role=', 'summary total=')), 'unframed observer row')
    _require(active is None and all(name in blocks for name in _SECTIONS), 'incomplete witness sections')
    for name, expected in _REQUIRED.items():
        _require(name in rc, 'missing '+name)
        _require(expected is None or rc[name] == expected, f'{name}={rc[name]} (expected {expected})')
    return blocks, rc['SC_START_RC']


def _digest(lines, expected):
    hashes = []
    for line in lines:
        # Ignore localized certutil decoration, not labels prepended to a digest.
        candidate = line.replace(' ', '').replace('\t', '')
        if _SHA.fullmatch(candidate):
            hashes.append(candidate.lower())
    _require(len(hashes) == 1 and hashes[0] == expected.lower(),
             'expected exactly one matching certutil SHA-256 line in HASH')


def _path(token):
    # FullPathName[256]; observer rejects 255-byte names as possibly truncated.
    _require(0 < len(token) <= 3*254, 'out-of-bounds path_pct')
    raw = unquote_to_bytes(token)
    canonical = ''.join(chr(c) if c in _WIRE_SAFE else f'%{c:02X}' for c in raw)
    _require(len(raw) <= 254 and b'\0' not in raw and token == canonical, 'invalid path_pct')
    path = raw.lower().replace(b'/', b'\\')                 # ASCII matching only
    _require(path.startswith(b'\\') or re.match(rb'[a-z]:\\', path), 'unrooted module path')
    return path


@dataclass(frozen=True)
class _Row:
    path: bytes
    size: int | None


@dataclass(frozen=True)
class _Snapshot:
    flags: int
    targets: tuple
    control: _Row


def module_snapshot(lines, phase):
    def need(ok, why):
        _require(ok, phase+': '+why)

    need(6 <= len(lines) <= 6+_MAX_MODULES, 'wrong number of observer lines')
    need(lines[0] == 'observer=1 machine=ARMNT', 'expected native ARMNT observer v1')
    need(lines[1] == 'os ntstatus=0x00000000 version=10.0.15035', 'wrong OS build or failed version read')
    ci = _CI.fullmatch(lines[2])
    need(ci and int(ci[1], 16) & 1, 'CI unavailable or CODEINTEGRITY_OPTION_ENABLED absent')
    need(lines[3] == 'modules class=11 ntstatus=0x00000000 valid=1 reason=ok', 'invalid class-11 inventory')
    need(lines[-1] == 'observer=complete', 'incomplete observer')
    summary = _SUM.fullmatch(lines[-2])
    need(summary, 'missing or malformed summary')
    total, ntarget, ncontrol = map(int, summary.groups())
    need(ncontrol == 1 and ntarget+ncontrol <= total <= _MAX_MODULES, 'impossible counts or missing control')
    rows = {'target': [], 'control': []}
    for line in lines[4:-2]:
        m = _ROW.fullmatch(line)
        need(m, 'malformed module line')
        role, basename, size, token = m.groups()
        path = _path(token)
        need(basename == _NAMES[role] and path.rsplit(b'\\', 1)[-1] == basename.encode('ascii'),
             'role, basename and actual path disagree')
        n = None if size == 'NA' else _u32(size, 'size_of_image')
        need(n is None or n > 0, 'invalid zero image size')
        rows[role].append(_Row(path, n))
    need(len(rows['target']) == ntarget and len(rows['control']) == ncontrol, 'row/summary count mismatch')
    control = rows['control'][0]
    need(control.path in _PATHS['control'] and control.size is not None, 'missing stock kernel path/size')
    return _Snapshot(int(ci[1], 16), tuple(rows['target']), control)


def observe(lines, *, sys_sha256, size_of_image) -> dict:
    """Return the five verdict fields; raise ValueError on unusable evidence.

    lines: decoded NATIVE.TXT or an iterable of decoded lines. sys_sha256 and
    size_of_image: the host-pinned SYS file digest and its PE SizeOfImage, not
    the file byte length. target_before/after count all exact-basename rows:
    wrong path/size never becomes a false zero. Unknown identity or conflicting
    SC/inventory evidence is inconclusive, never a verified load/refusal.
    """
    _require(isinstance(sys_sha256, str) and _SHA.fullmatch(sys_sha256), 'invalid host SYS SHA-256')
    _require(type(size_of_image) is int and 0 < size_of_image <= _U32_MAX, 'invalid host SizeOfImage')
    blocks, start = _envelope(lines)
    _digest(blocks['HASH'], sys_sha256)
    before = module_snapshot(blocks['BEFORE'], 'BEFORE')
    after = module_snapshot(blocks['AFTER'], 'AFTER')
    _require(before.flags == after.flags, 'CI flags changed between observations')
    _require(before.control == after.control, 'stock kernel path or image size changed')
    b, a = len(before.targets), len(after.targets)
    verdict = 'inconclusive'
    if b == 0:
        if a == 1 and start == 0:
            target = after.targets[0]
            if target.path in _PATHS['target'] and target.size == size_of_image:
                verdict = 'loaded'
        elif a == 0 and start != 0:
            verdict = 'signature_refused' if start == 577 else 'not_resident_other_error'
    return dict(ci_options=f'0x{before.flags:08X}', target_before=b, target_after=a,
                sc_start_rc=start, verdict=verdict)
