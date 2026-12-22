"""Execute pinned MiCode clock ops on integer state, with no device I/O."""
import json
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
REV = '79b4898e25fe3b506ff902e182b47068598c838a'
BLOBS = {
    'tegra12_clocks.c': 'd528f2c519ca45cb44ca4d0522fb89ca8f605c71',
    'clock.c': 'ba26313026a375c96162a4a15d0f3abcb4751562',
    'clock.h': '7dae4b7405394216099f92623c231c20bf433b13',
}


TYPES = r'''
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint32_t u32;
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "trace invariant: %s\n", #x); exit(1); } } while (0)
#define BUG_ON(x) CHECK(!(x))
struct clk;
struct clk_ops {
    int (*enable)(struct clk *);
    void (*disable)(struct clk *);
    void (*reset)(struct clk *, bool);
};
enum clk_state { UNINITIALIZED, ON, OFF };
struct clk {
    const char *name;
    struct clk_ops *ops;
    struct clk *parent;
    struct { struct { unsigned clk_num; } periph; } u;
    unsigned long max_rate, min_rate;
    u32 refcnt, flags;
    enum clk_state state;
    bool set, auto_dvfs;
};
static struct clk tegra_pll_ref = { .name = "pll_ref" };
#define DEFINE_SPINLOCK(name) int name
#define spin_lock_irqsave(lock, flags) do { CHECK(!*(lock)); *(lock) = 1; (flags) = 0; } while (0)
#define spin_unlock_irqrestore(lock, flags) do { CHECK(*(lock) && !(flags)); *(lock) = 0; } while (0)
#define pr_debug(...) ((void)0)
#define trace_clock_enable(...) ((void)0)
#define trace_clock_disable(...) ((void)0)
#define clk_stats_update(c) ((void)(c))
#define clk_is_auto_dvfs(c) ((c)->auto_dvfs)
static int rejected_dvfs_call(void) { abort(); }
#define tegra_dvfs_set_rate(c, rate) rejected_dvfs_call()
#define tegra_read_chipid() (abort(), 0UL)
#define EXPORT_SYMBOL(name)
#define WARN(condition, ...) do { if (condition) event("warn"); } while (0)
/* This is the clock.h:86 high bit as u32, avoiding a signed host left shift. */
#define BUS_RATE_LIMIT (UINT32_C(1) << 31)
'''

ADAPTER = r'''
enum { MASK = 1u << 24, GATE_OTHER = 0x40000201u, RESET_OTHER = 0x50001080u };
static u32 gate_word, reset_word, parent_refs;
static bool fail_parent;
static const char *events[16];
static size_t count;
static void event(const char *name) {
    CHECK(count < sizeof(events) / sizeof(*events));
    events[count++] = name;
}
static void put_word(u32 value, u32 offset) {
    CHECK(value == MASK);
    switch (offset) {
    case CLK_OUT_ENB_SET_X: gate_word |= value; event("gate_set"); break;
    case CLK_OUT_ENB_CLR_X: gate_word &= ~value; event("gate_clear"); break;
    case RST_DEVICES_SET_X: reset_word |= value; event("reset_set"); break;
    case RST_DEVICES_CLR_X: reset_word &= ~value; event("reset_clear"); break;
    default: abort();
    }
}
static u32 get_word(u32 offset) {
    switch (offset) {
    case RST_DEVICES_X: event("read_reset"); return reset_word;
    /* The return value of an alias readback is never used by the extracted macro. */
    case CLK_OUT_ENB_SET_X: event("readback_gate_set"); return 0;
    case CLK_OUT_ENB_CLR_X: event("readback_gate_clear"); return 0;
    default: abort();
    }
}
static void udelay(unsigned usec) {
    switch (usec) {
    case 2: event("delay_us:2"); break;
    case 5: event("delay_us:5"); break;
    default: abort();
    }
}
/* Every address expression below is an integer offset. No pointer is formed. */
#define reg_clk_base UINT32_C(0)
#define __raw_writel(value, offset) put_word((value), (offset))
#define __raw_readl(offset) get_word(offset)
#define clk_writel(value, offset) put_word((value), (offset))
#define clk_readl(offset) get_word(offset)
static int tegra_clk_prepare_enable(struct clk *p) {
    CHECK(p == &tegra_pll_ref);
    if (fail_parent) { event("parent_get_failed"); return -5; }
    parent_refs++;
    event("parent_get");
    return 0;
}
static void tegra_clk_disable_unprepare(struct clk *p) {
    CHECK(p == &tegra_pll_ref && parent_refs > 0);
    parent_refs--;
    event("parent_put");
}
'''

RUNNER = r'''
static unsigned input_bit(const char *s) {
    CHECK(s[0] == '0' || s[0] == '1');
    CHECK(s[1] == 0);
    return (unsigned)(s[0] - '0');
}
static void snapshot(char op, int result) {
    unsigned id = tegra_clk_gpu.u.periph.clk_num;
    CHECK(!periph_refcount_lock);
    CHECK(parent_refs == !!tegra_clk_gpu.refcnt);
    CHECK((gate_word & ~MASK) == GATE_OTHER && (reset_word & ~MASK) == RESET_OTHER);
    printf("%c %d %u %d %u %u", op, result, tegra_clk_gpu.refcnt,
           tegra_periph_clk_enable_refcount[id], !!(gate_word & MASK), !!(reset_word & MASK));
    for (size_t i = 0; i < count; i++) printf(" %s", events[i]);
    putchar('\n');
    count = 0;
}
int main(int argc, char **argv) {
    struct clk *c = &tegra_clk_gpu;
    CHECK(argc == 8 && argv[1][0] != 0 && argv[1][1] == 0 && strlen(argv[7]) <= 16);
    CHECK(!strcmp(c->name, "gpu_ref") && c->flags == 0 && !c->auto_dvfs);
    CHECK(c->parent == &tegra_pll_ref && c->u.periph.clk_num == 184 && c->ops == &tegra_clk_gpu_ops);
    switch (argv[1][0]) {
    case 'g': break;
    case 'm': c->flags = PERIPH_MANUAL_RESET; break;
    case 'n': c->flags = PERIPH_NO_RESET; break;
    default: abort();
    }
    c->refcnt = input_bit(argv[2]);
    tegra_periph_clk_enable_refcount[c->u.periph.clk_num] = (int)input_bit(argv[3]);
    gate_word = GATE_OTHER | (input_bit(argv[4]) * MASK);
    reset_word = RESET_OTHER | (input_bit(argv[5]) * MASK);
    fail_parent = input_bit(argv[6]);
    parent_refs = !!c->refcnt;
    snapshot('i', 0);
    for (const char *p = argv[7]; *p; p++) {
        int ret = 0;
        switch (*p) {
        case '+': ret = clk_enable_locked(c); break;
        case '-': clk_disable_locked(c); break;
        case 'a': tegra_periph_reset_assert(c); break;
        case 'd': tegra_periph_reset_deassert(c); break;
        default: abort();
        }
        snapshot(*p, ret);
    }
    return 0;
}
'''


def _source():
    pinned = runpy.run_path(str(HERE.parent / 'gpu-controller-claims' / 'native.py'))
    if pinned['REV'] != REV:
        raise ValueError('unexpected MiCode pin in membership helper')
    lines, sources = {}, []
    for filename, oid in BLOBS.items():
        text, member = pinned['member'](filename)
        if member['blob'] != oid:
            raise ValueError('unexpected pinned blob for ' + filename)
        lines[filename] = text.splitlines(keepends=True)
        sources.append(member)

    def fragment(filename, first, last):
        directive = f'#line {first} "MiCode/{filename}"'
        return directive + chr(10) + ''.join(lines[filename][first - 1:last])

    clk, core, hdr = 'tegra12_clocks.c', 'clock.c', 'clock.h'
    code = ''.join((TYPES, fragment(hdr, 39, 39), fragment(hdr, 67, 70), fragment(hdr, 84, 84),
                    fragment(clk, 51, 77), fragment(clk, 89, 106), fragment(clk, 677, 678),
                    fragment(clk, 713, 725), ADAPTER, fragment(clk, 693, 698),
                    fragment(clk, 4420, 4497), fragment(clk, 7581, 7602),
                    fragment(core, 271, 327), fragment(core, 861, 873), RUNNER))
    return code, sources


# Independent expectations: consumer refs, shared enable-bit refs, gate on, reset asserted.
# The compact integer tuples are unpacked into named fields in the public result.
GATE = ('parent_get', 'gate_set', 'readback_gate_set', 'delay_us:2')
RELEASED = GATE + ('read_reset',)
ASSERTED = RELEASED + ('delay_us:5', 'reset_clear')
OFF = ('gate_clear', 'readback_gate_clear', 'delay_us:2', 'parent_put')
CASES = {
    'stock_first_asserted_nested': ('g', (0, 0, 0, 1), False, [
        ('+', (1, 1, 1, 0), ASSERTED), ('+', (2, 1, 1, 0), ()),
        ('-', (1, 1, 1, 0), ()), ('-', (0, 0, 0, 0), OFF)]),
    'stock_first_already_released': ('g', (0, 0, 0, 0), False, [
        ('+', (1, 1, 1, 0), RELEASED), ('-', (0, 0, 0, 0), OFF)]),
    'preexisting_untracked_gate': ('g', (0, 0, 1, 0), False, [
        ('+', (1, 1, 1, 0), RELEASED), ('-', (0, 0, 0, 0), OFF)]),
    'foreign_counted_clock_and_explicit_reset': ('g', (1, 1, 1, 0), False, [
        ('+', (2, 1, 1, 0), ()), ('-', (1, 1, 1, 0), ()),
        ('d', (1, 1, 1, 0), ('reset_clear',)), ('a', (1, 1, 1, 1), ('reset_set',)),
        ('d', (1, 1, 1, 0), ('reset_clear',))]),
    'synthetic_other_holder_of_same_bit': ('g', (0, 1, 1, 1), False, [
        ('+', (1, 2, 1, 1), ('parent_get',)), ('-', (0, 1, 1, 1), ('parent_put',))]),
    'synthetic_parent_failure': ('g', (0, 0, 0, 1), True, [
        ('+', (0, 0, 0, 1), ('parent_get_failed',))]),
    'control_manual_reset': ('m', (0, 0, 0, 1), False, [
        ('+', (1, 1, 1, 1), GATE), ('d', (1, 1, 1, 0), ('reset_clear',)),
        ('a', (1, 1, 1, 1), ('reset_set',)), ('-', (0, 0, 0, 1), OFF)]),
    'control_no_reset': ('n', (0, 0, 0, 1), False, [
        ('+', (1, 1, 1, 1), GATE), ('d', (1, 1, 1, 1), ()),
        ('a', (1, 1, 1, 1), ()), ('-', (0, 0, 0, 1), OFF)]),
}
OP = {'i': 'initial', '+': 'enable', '-': 'disable', 'a': 'reset_assert', 'd': 'reset_deassert'}
MODE = {'g': 'gpu_ref declaration', 'm': 'PERIPH_MANUAL_RESET control', 'n': 'PERIPH_NO_RESET control'}


def _case(exe, name, mode, initial, fail_parent, expected):
    ops = ''.join(row[0] for row in expected)
    argv = [str(exe), mode, *map(str, initial), str(int(fail_parent)), ops]
    rows = subprocess.check_output(argv, text=True, timeout=5).splitlines()
    wanted = [('i', initial, ())] + expected
    if len(rows) != len(wanted):
        raise ValueError('missing or extra native snapshots: ' + name)
    steps = []
    for row, (op, state, events) in zip(rows, wanted):
        raw_op, rc, consumer, shared, gate, reset, *observed = row.split()
        numbers = tuple(map(int, (consumer, shared, gate, reset)))
        expected_rc = -5 if fail_parent and op == '+' else 0
        if (raw_op, int(rc), numbers, tuple(observed)) != (op, expected_rc, state, events):
            raise ValueError(f'unexpected MiCode trace in {name} at {OP[op]}: {row}')
        steps.append({'op': OP[op], 'consumer_refs': numbers[0], 'shared_bit_refs': numbers[1],
                      'gate_on': bool(numbers[2]), 'reset_asserted': bool(numbers[3]), 'events': observed})
        if op == '+':  # Only clk_enable_locked has a return value, the other ops are void.
            steps[-1]['return'] = int(rc)
    return {'mode': MODE[mode], 'initial': steps[0], 'steps': steps[1:]}


def measure(workdir: Path) -> dict:
    """Run bounded, single-threaded host traces in a fresh temporary subdirectory."""
    code, sources = _source()
    with TemporaryDirectory(prefix='native-clock-', dir=workdir) as tmp:
        src, exe = Path(tmp) / 'trace.c', Path(tmp).resolve() / 'trace'
        src.write_text(code, encoding='utf-8')
        # Native side-effect reads deliberately store to unused locals on its APB branch.
        subprocess.run(['cc', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-but-set-variable', '-fsanitize=undefined',
                        '-fno-sanitize-recover=undefined', str(src), '-o', str(exe)], check=True, timeout=30)
        cases = {name: _case(exe, name, *spec) for name, spec in CASES.items()}
    return {'revision': REV, 'sources': sources,
            'clock': {'name': 'gpu_ref', 'id': 184, 'parent': 'pll_ref', 'declared_flags': 0},
            'scope': 'Pinned legacy clock core, GPU initializer and peripheral ops; only integer aliases, '
                     'parent stub, counted delays, seeded refs and no-op instrumentation. No runtime '
                     'flags, concurrent users, actual time, board ownership, rail, MC, or GPU state measured.',
            'case_count': len(cases), 'step_count': sum(len(c['steps']) for c in cases.values()), 'cases': cases}


if __name__ == '__main__':
    with TemporaryDirectory(prefix='mocha-native-clock-') as work:
        print(json.dumps(measure(Path(work)), indent=2))
