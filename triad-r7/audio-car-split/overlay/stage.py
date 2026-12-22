#!/usr/bin/python3 -B
"""Apply the split-CAR overlay to an otherwise untouched latch.stage(tree)."""
import hashlib
import json
from pathlib import Path
import stat

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MANIFEST = ROOT / 'build/windows-triad-r7/audio-buffer-latch-1/build.json'
MANIFEST_SHA = 'bbe20b8b4a176db24e2d230bf1b74e7ee1dc4990cacbffd36a6e2615505b8231'
SYS_SHA = '4079747d84cbb3e83b5322a14845c2f031ca5d65af8eb8be4164594be0ee3a35'
BOARD = 'audio-speaker/board.c'
HEADER = 'audio-speaker/mocha_speaker.h'
LAYOUT = 'audio-speaker/tests/arm_layout.c'
CAR = 'audio-speaker/car.c'
# The layout probe is staged, but is not among the WDK link-report sources.
OUTPUTS = {
    BOARD: 'd117b7595f985e31fa8715baab0e2443490b25d715aff6a4b2fd7acd70b1debf',
    HEADER: '8ab1e3e0fc1e43872bc4130462ab3a2ddecbfd0ad693f2b92b7bbf1ef506cfd7',
    LAYOUT: '435266a4aefd4aa380d22e33164462a40d4598f2f1d4ebadb08b2faba193974a',
    CAR: '8ad07fd5be35455ea12be9f68a247358abafcb0cd6a122f7668c73f5eecb9f50',
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def baseline():
    data = MANIFEST.read_bytes()
    require(digest(data) == MANIFEST_SHA, 'Unexpected buffer-latch build manifest')
    report = json.loads(data)
    require(report['sys_sha256'] == SYS_SHA and report['target'] == 'ARMNT 15035'
            and report['endpoint_only'] is False, 'Wrong buffer-latch baseline')
    linked = {p: meta['sha256'] for p, meta in report['sources'].items()}
    return linked, dict(linked, **{
        LAYOUT: 'cf214c042960e61fe56d617ba19409949c8837c9577145793f10e0ac673f71f9',
        'audio-windows/verify_filters.cpp': report['filter_probe']['source_sha256'],
        'audio-windows/MochaAud.inf': 'db1cc016194ee15af124576117552d5946210974db48dd567b501e01a9bd7ab4',
    })


def one(text, old, new):
    require(text.count(old) == 1, 'Unexpected overlay anchor: ' + old.splitlines()[0])
    return text.replace(old, new)


def render(inputs):
    board = inputs[BOARD].decode('ascii')
    first = board.index('/* Identify an aperture ')
    end = board.index('/* The channel reloads', first)
    board = board[:first] + (HERE / 'resources.inc').read_text(encoding='ascii') + chr(10) + board[end:]
    board = one(board,
                '    for (i=0;i<RegionCount;++i) if (b->regs[i]) MmUnmapIoSpace(b->regs[i],i==Car ? b->carBytes : resources[i].bytes);',
                '''    if (b->carHigh) MmUnmapIoSpace(b->carHigh,b->carHighBytes);
    for (i=0;i<RegionCount;++i) if (b->regs[i]) MmUnmapIoSpace(b->regs[i],resources[i].bytes);''')

    header = one(inputs[HEADER].decode('ascii'), '''    ULONG progressBytes;
} MOCHA_BOARD;''',
                 '''    ULONG progressBytes;
    /* ARMNT tail padding belongs to the frozen 360-byte prefix. */
    DECLSPEC_ALIGN(8) PUCHAR carHigh;
    ULONG carHighBytes;
} MOCHA_BOARD;

#if defined(_ARM_)
C_ASSERT(FIELD_OFFSET(MOCHA_BOARD, carBytes) == 224);
C_ASSERT(FIELD_OFFSET(MOCHA_BOARD, carHigh) == 360);
C_ASSERT(FIELD_OFFSET(MOCHA_BOARD, carHighBytes) == 364);
C_ASSERT(sizeof(MOCHA_BOARD) == 368);
#endif

#define CAR_LOW_BYTES  0x280u
#define CAR_HIGH_START 0x298u
#define CAR_END        0x500u
#define CAR_SPARE_END  0x560u
ULONG MochaCarRead(MOCHA_BOARD *b, ULONG offset);
VOID MochaCarWrite(MOCHA_BOARD *b, ULONG offset, ULONG value);
VOID MochaCarBits(MOCHA_BOARD *b, ULONG offset, ULONG mask, ULONG value);''')
    header = one(header, '    return READ_REGISTER_ULONG((PULONG)(b->regs[r] + offset));',
                 '''    if (r == Car) return MochaCarRead(b, offset);
    if ((ULONG)r >= RegionCount) return 0;
    return READ_REGISTER_ULONG((PULONG)(b->regs[r] + offset));''')
    header = one(header, '    WRITE_REGISTER_ULONG((PULONG)(b->regs[r] + offset), value);',
                 '''    if (r == Car) { MochaCarWrite(b, offset, value); return; }
    if ((ULONG)r >= RegionCount) return;
    WRITE_REGISTER_ULONG((PULONG)(b->regs[r] + offset), value);''')
    header = one(header, '    Put(b, r, offset, (Reg(b, r, offset) & ~mask) | (value & mask));',
                 '''    if (r == Car) { MochaCarBits(b, offset, mask, value); return; }
    Put(b, r, offset, (Reg(b, r, offset) & ~mask) | (value & mask));''')
    layout = one(inputs[LAYOUT].decode('ascii'), '    FIELD_OFFSET(MOCHA_BOARD, closing),',
                 '''    FIELD_OFFSET(MOCHA_BOARD, closing),
    FIELD_OFFSET(MOCHA_BOARD, carHigh),
    FIELD_OFFSET(MOCHA_BOARD, carHighBytes),''')
    return {BOARD: board.encode('ascii'), HEADER: header.encode('ascii'),
            LAYOUT: layout.encode('ascii'), CAR: (HERE / 'car.c').read_bytes()}


def stage(tree: Path) -> dict:
    """Validate the entire private input tree, apply once, return the WDK source hashes."""
    tree = Path(tree)
    require(tree.is_dir() and not tree.is_symlink() and tree.resolve() != ROOT,
            'Expected an existing private latch.stage(tree), not the original tree')
    linked, expected = baseline()
    directories = {parent for key in expected for parent in Path(key).parents}
    entries = list(tree.rglob('*'))
    require(not any(p.is_symlink() for p in entries), 'Symlink in private tree')
    inputs = {}
    for p in entries:
        if p.is_dir():
            require(p.relative_to(tree) in directories, 'Unexpected staged directory: ' + str(p))
            continue
        key = p.relative_to(tree).as_posix()
        meta = p.stat()
        require(key in expected and stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1,
                'Unexpected or nonprivate staged file: ' + key)
        data = p.read_bytes()
        require(digest(data) == expected[key], 'Unexpected staged input: ' + key)
        inputs[key] = data
    require(inputs.keys() == expected.keys(), 'Incomplete buffer-latch stage')
    result = render(inputs)
    require({key: digest(data) for key, data in result.items()} == OUTPUTS,
            'Unexpected split overlay output; no staged file modified')
    for key, data in result.items():
        (tree / key).write_bytes(data)
    return {key: digest(result[key]) if key in result else linked[key] for key in [*linked, CAR]}
