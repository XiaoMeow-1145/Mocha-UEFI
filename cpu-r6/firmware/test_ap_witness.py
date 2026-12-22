#!/usr/bin/env python3
"""Host regression for the production R7 BSP witness gate, not a board test.

Only the clock and cache invalidate are mocked. The producer fixture follows
ap_entry.S (Aff0 << 12) and parking_v1.S (ten little-endian words). All C
compiler products live in a new temporary directory. No firmware is executed.
"""
import argparse
import itertools
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

SOURCE = Path(__file__).resolve().parents[2] / 'mocha_winacpi.c'
PAGE = 4096
TRACE = struct.Struct('<10I')
CPUS = (1, 2, 3)


def pages(cpus=(), bad=None, decoys=False):
    memory = bytearray(4 * PAGE)

    def emit(cpu, offset, corrupt=()):
        words = [0x4b524150, 0x80000000 | cpu, 0x412fc0f1, 0x1d3, 0x1800,
                 1, 2, 1, 0, 0]
        for field, value in corrupt:
            words[field] = value
        TRACE.pack_into(memory, offset, *words)

    for cpu in cpus:
        emit(cpu, cpu * PAGE, (bad or {}).get(cpu, ()))
    if decoys:
        for cpu in CPUS:
            emit(cpu, cpu * TRACE.size)  # All inside the unused BSP trace page.
    return bytes(memory)


HOST = r'''
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef unsigned long ulong;
#define EFI_PAGE_SIZE 4096u
/* PROD_DECLS */
_Static_assert(sizeof(struct mocha_ap_trace) == 40 && WINACPI_MAX_CPUS == 4,
               "producer fixture ABI mismatch");
_Static_assert(MOCHA_AP_TIMEOUT_MS == 500, "update the modeled deadline");
static uintptr_t mocha_ap_trace_address;
static unsigned char snapshots[2][4 * EFI_PAGE_SIZE];
static unsigned invalidate_calls, offsets[3], waits, publish_tick, active_snapshot;
static bool started;

static ulong get_timer(ulong base)
{
    if (!started && base == 0) { started = true; return 1000; }
    if (base != 1000 || ++waits > 5) exit(81);
    if (waits == publish_tick) {
        active_snapshot = 1;
        memcpy((void *)mocha_ap_trace_address, snapshots[1], sizeof(snapshots[1]));
    }
    return waits * 100;  /* 100, 200, ... since start, in milliseconds. */
}

static void mocha_ap_invalidate(void *p, size_t n)
{
    uintptr_t off = (uintptr_t)p - mocha_ap_trace_address;
    unsigned slot = invalidate_calls % 3;
    if (n != 40 || off > sizeof(snapshots[0]) - n || invalidate_calls >= 15) exit(82);
    if (invalidate_calls < 3) offsets[slot] = (unsigned)off;
    else if (offsets[slot] != off) exit(83);
    ++invalidate_calls;
}
/* PROD_GATE */
int main(int argc, char **argv)
{
    if (argc != 2 || fread(snapshots, 1, sizeof(snapshots), stdin) != sizeof(snapshots)
        || fgetc(stdin) != EOF) return 84;
    publish_tick = (unsigned)strtoul(argv[1], NULL, 10);
    void *arena = aligned_alloc(EFI_PAGE_SIZE, sizeof(snapshots[0]));
    if (!arena) return 85;
    memcpy(arena, snapshots[0], sizeof(snapshots[0]));
    mocha_ap_trace_address = (uintptr_t)arena;
    bool ready = mocha_ap_witness();
    if (!started || memcmp(arena, snapshots[active_snapshot], sizeof(snapshots[0]))) return 86;
    printf("%u %u %u %u %u %u\n", (unsigned)ready, waits, invalidate_calls,
           offsets[0], offsets[1], offsets[2]);
    free(arena);
    return 0;
}
'''


def compile_gate(root, text, packed=False):
    # All production predicates, polling, threshold and reporting run verbatim.
    def extract(pattern):
        match = re.search(pattern, text, re.MULTILINE)
        if not match:
            raise ValueError('production definition not found: ' + pattern)
        return match[0]

    decls = [extract(r'^#define ' + name + r'[ \t]+[^\n]+') for name in
             ('WINACPI_MAX_CPUS', 'MOCHA_AP_MAGIC', 'MOCHA_AP_TIMEOUT_MS')]
    decls.append(extract(r'^struct mocha_ap_trace \{\n[\s\S]*?^\};'))
    gate = extract(r'^static bool mocha_ap_witness\(void\)\s*\{[\s\S]*?^\}')
    if packed:
        # Negative control: reproduce just the old 40-byte stride, in scratch.
        gate, count = re.subn(r'\bi\s*\*\s*EFI_PAGE_SIZE\b',
                              'i * sizeof(struct mocha_ap_trace)', gate)
        if count != 1:
            raise ValueError('cannot construct the packed-stride negative control')
    program = HOST.replace('/* PROD_DECLS */', '\n'.join(decls)).replace('/* PROD_GATE */', gate)
    exe = root / ('packed-control' if packed else 'production')
    subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                    '-fno-strict-aliasing', '-x', 'c', '-', '-o', exe],
                   cwd=root, input=program, text=True, check=True, timeout=20)
    return exe


def check(exe, label, first, valid, waits, *, late=None, tick=0, stride=PAGE):
    run = subprocess.run([exe, str(tick)], input=first + (late if late is not None else first),
                         capture_output=True, timeout=2, check=False)
    if run.returncode:
        raise AssertionError(f'{label}: harness exit {run.returncode}; {run.stderr!r}')
    ready = valid == 3
    probes = 3 * (waits + 1 if ready else waits)
    expected = [] if ready else [f'WINPROBE AP witness {valid}/3, staying single core']
    expected.append(f'{int(ready)} {waits} {probes} {stride} {2*stride} {3*stride}')
    got = run.stdout.decode('ascii').splitlines()
    if got != expected:
        raise AssertionError(f'{label}: expected {expected!r}, got {got!r}')


def regression(exe):
    cases = 0
    for n in range(4):
        for subset in itertools.combinations(CPUS, n):
            for decoys in (False, True):
                check(exe, f'pages={subset}, packed decoys={decoys}', pages(subset, decoys=decoys),
                      n, 0 if n == 3 else 5)
                cases += 1
    for cpu in CPUS:
        for field, value in ((0, 0), (1, 0x80000000 | (cpu % 3 + 1)),
                             (3, 0x1df), (4, 0x1801), (5, 0)):
            check(exe, f'CPU{cpu} invalid word {field}',
                  pages(CPUS, bad={cpu: [(field, value)]}, decoys=True), 2, 5)
            cases += 1
    check(exe, 'witness arrives at 400 ms', pages((1, 2)), 3, 4, late=pages(CPUS), tick=4)
    check(exe, 'arrival at deadline must not trigger an extra scan',
          pages((1, 2)), 2, 5, late=pages(CPUS), tick=5)
    return cases + 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--packed-control', action='store_true',
                        help='also demonstrate both failure directions of the old stride')
    args = parser.parse_args()
    if sys.byteorder != 'little':
        raise SystemExit('this native host test requires a little-endian C target')
    source = SOURCE.read_text()
    with tempfile.TemporaryDirectory(prefix='mocha-ap-witness-') as d:
        root = Path(d)
        cases = regression(compile_gate(root, source))
        print(f'production: {cases} cases passed; page offsets 4096/8192/12288; timeout 500 ms')
        if args.packed_control:
            exe = compile_gate(root, source, packed=True)
            check(exe, 'old stride misses AP pages', pages(CPUS), 0, 5, stride=TRACE.size)
            check(exe, 'old stride accepts decoys alone', pages(decoys=True), 3, 0, stride=TRACE.size)
            print('packed-stride control: missed 3 real records and accepted 3 decoys; offsets 40/80/120')


if __name__ == '__main__':
    main()
