"""Run MiCode's legacy PLLP/output code on integer words. No MMIO or live clocks."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
REV = '79b4898e25fe3b506ff902e182b47068598c838a'
COMMUNITY = '3a331b14caf0394a4b25365cbc2c9b237393ff9c'
COMMUNITY_POLICY = '6e1b33c4c278e7d9fddb24c4c54d78633c8af176'
BLOBS = {
    'tegra12_clocks.c': 'd528f2c519ca45cb44ca4d0522fb89ca8f605c71',
    'clock.c': 'ba26313026a375c96162a4a15d0f3abcb4751562',
    'clock.h': '7dae4b7405394216099f92623c231c20bf433b13',
    'common.c': 'cceceeeafbae8998a447ba2993e3d18d536371ab',
    'powergate-t12x.c': 'd2d8c9d22402e22aa747e90ff93d2ffc2beb23ad',
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


PREAMBLE = r'''
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int64_t s64;
_Static_assert(sizeof(unsigned) == 4, "need a 32-bit unsigned");
#define BIT(i) (1u << (i))
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "model: %s\n", #x); exit(1); } } while (0)
#define BUG() do { fprintf(stderr, "MiCode BUG: %s\n", __func__); exit(91); } while (0)
#define do_div(n, d) ((n) /= (d)) /* only quotient is used in these functions */
#define DIV_ROUND_UP(n, d) (((n) + (d) - 1) / (d))
#define IS_ERR_VALUE(x) ((unsigned long)(x) >= (unsigned long)-4095L)
#define pr_debug(...) ((void)0)
#define pr_err(...) ((void)0)
#define pr_info(...) ((void)0)
#define pr_warning(...) ((void)0)
#define trace_clock_set_rate(...) ((void)0)
#define trace_clock_set_start(...) ((void)0)
#define trace_clock_set_done(...) ((void)0)
#define trace_clock_enable(...) ((void)0)
#define EXPORT_SYMBOL(name)
#define CONFIG_TEGRA_PRE_SILICON_SUPPORT 1 /* exercise native selector with SI and FPGA masks */
'''

MODEL = r'''
struct clk;
struct clk_ops {
    void (*init)(struct clk *);
    int (*enable)(struct clk *);
    void (*disable)(struct clk *);
    int (*set_rate)(struct clk *, unsigned long);
    long (*round_rate)(struct clk *, unsigned long);
    int (*shared_bus_update)(struct clk *);
};
struct clk {
    const char *name;
    u32 flags, reg, reg_shift, mul, div, refcnt;
    struct clk *parent;
    struct clk_ops *ops;
    enum clk_state state;
    bool set, auto_dvfs, locked;
    unsigned long max_rate, rate;
    union {
        struct {
            unsigned long input_min, input_max, cf_min, cf_max, vco_min, vco_max, fixed_rate;
            const struct clk_pll_freq_table *freq_table;
            int lock_delay;
        } pll;
        struct { unsigned long default_rate; } pll_div;
        struct { unsigned long threshold; } system, periph;
        struct { unsigned long backup_rate; } cpu;
        struct { unsigned long rate; } shared_bus_user;
    } u;
};
static struct clk tegra_pll_ref = { .name = "pll_ref" };
static struct clk tegra_pll_p_out1, tegra_pll_p_out3, tegra_clk_sbus_cmplx, tegra_clk_host1x;
static struct clk tegra_clk_virtual_cpu_g, tegra_clk_virtual_cpu_lp;
static unsigned platform;
#define tegra_platform_is_qt() (platform == TEGRA_CLK_INIT_PLATFORM_QT)
#define tegra_clk_platform_mask() (platform)
#define DEFINE_SPINLOCK(name) int name
#define spin_lock_irqsave(l, f) do { CHECK(!*(l)); *(l) = 1; (f) = 0; } while (0)
#define spin_unlock_irqrestore(l, f) do { CHECK(*(l) && !(f)); *(l) = 0; } while (0)
#define clk_lock_save(c, f) do { CHECK(!(c)->locked); (c)->locked = true; *(f) = 0; } while (0)
#define clk_unlock_restore(c, f) do { CHECK((c)->locked && !*(f)); (c)->locked = false; } while (0)
#define clk_stats_update(c) ((void)(c))
#define clk_is_auto_dvfs(c) ((c)->auto_dvfs)
#define clk_rate_change_notify(c, r) ((void)(c), (void)(r))
static int unexpected(void) { fputs("unexpected native branch\n", stderr); exit(2); }
#define tegra_dvfs_set_rate(...) unexpected()
#define clk_disable_locked(...) ((void)unexpected())
#define tegra_clk_disable_unprepare(...) ((void)unexpected())
#define tegra_clk_clip_rate_for_parent(...) unexpected()
#define clk_set_parent(...) unexpected()
#define tegra12_utmi_param_configure(...) ((void)unexpected())
#define usb_plls_hw_control_enable(...) ((void)unexpected())
#define xusb_padctl_readl(...) ((u32)unexpected())
#define xusb_padctl_writel(...) ((void)unexpected())
#define clk_writel(...) ((void)unexpected())
static int tegra12_pll_clk_enable(struct clk *c) { (void)c; return unexpected(); }
static void tegra12_pll_clk_disable(struct clk *c) { (void)c; unexpected(); }
static int tegra12_pll_clk_set_rate(struct clk *c, unsigned long r) { (void)c; (void)r; return unexpected(); }
static void tegra12_pllp_init_dependencies(unsigned long);
static int tegra_clk_prepare_enable(struct clk *);
unsigned long clk_get_rate(struct clk *);
int clk_set_rate(struct clk *, unsigned long);

/* Integer offsets only. The native delayed write must include its readback and delay. */
static u32 root_word, out_word;
static unsigned root_reads, count;
static struct { char op; u32 value; } events[16];
static void record(char op, u32 value) {
    CHECK(count < sizeof(events) / sizeof(*events));
    events[count].op = op; events[count++].value = value;
}
static u32 clk_readl(u32 offset) {
    if (offset == 0xa0) { ++root_reads; return root_word; }
    CHECK(offset == 0x67c); record('r', out_word); return out_word;
}
static void put_word(u32 value, u32 offset) {
    CHECK(offset == 0x67c); record('w', value); out_word = value;
}
static u32 readback(u32 offset) {
    CHECK(offset == 0x67c && count && events[count-1].op == 'w');
    record('b', out_word); return out_word;
}
static void udelay(unsigned us) {
    CHECK(us == 2 && count && events[count-1].op == 'b'); record('d', us);
}
#define reg_clk_base 0u
#define __raw_writel(v, r) put_word((v), (r))
#define __raw_readl(r) readback(r)
'''

DISPATCH = r'''
static struct clk *tegra_get_clock_by_name(const char *name) {
    if (!strcmp(name, tegra_pll_p_out5.name)) return &tegra_pll_p_out5;
    CHECK(!strcmp(name, tegra_pll_p.name)); return &tegra_pll_p;
}
static int tegra_clk_prepare_enable(struct clk *c) {
    if (c == &tegra_pll_p) {
        /* The SI table cases start with an already-on, already-held parent. */
        CHECK(c->state == ON && c->refcnt); ++c->refcnt; return 0;
    }
    CHECK(c == &tegra_pll_p_out5); return clk_enable_locked(c);
}
'''

RUNNER = r'''
int main(void) {
    struct clk *p = &tegra_pll_p, *c = &tegra_pll_p_out5;
    const struct clk root_decl = *p, out_decl = *c;
    unsigned ref, base, seed, policy, injected;
    CHECK(!strcmp(c->name,"pll_p_out5") && c->parent == p && c->ops == &tegra_pll_div_ops);
    CHECK(!strcmp(p->name,"pll_p") && p->parent == &tegra_pll_ref && p->ops == &tegra_pllp_ops);
    CHECK(c->flags == (DIV_U71 | DIV_U71_FIXED) && !c->u.pll_div.default_rate);
    CHECK(!strcmp(policy_row[0].name,c->name) && !strcmp(policy_row[0].parent,p->name));
    CHECK(policy_row[0].platform == TEGRA_CLK_INIT_PLATFORM_SI && policy_row[0].enabled);
    printf("meta %u %u %u %lu %u %u %u %u %u %lu %u %lu %lu\n", c->reg,c->reg_shift,c->flags,
        c->max_rate,(u32)PLL_OUT_CLKEN << c->reg_shift,(u32)PLL_OUT_RESET_DISABLE << c->reg_shift,
        (u32)PLL_OUT_OVERRIDE << c->reg_shift,(u32)PLL_OUT_RATIO_MASK << c->reg_shift,
        p->reg,p->max_rate,PLLP_DEFAULT_FIXED_RATE,policy_row[0].rate,c->u.pll_div.default_rate);
    int fields;
    while ((fields = scanf("%u %u %u %u %u", &ref,&base,&seed,&policy,&injected)) == 5) {
        *p = root_decl; *c = out_decl; tegra_pll_ref.rate = ref;
        root_word = base; out_word = seed; count = root_reads = 0;
        p->ops->init(p);
        CHECK(root_reads == 1 && !count && !c->u.pll_div.default_rate);
        CHECK(p->u.pll.fixed_rate == clk_get_rate(p));
        p->refcnt = p->state == ON;
        CHECK(policy <= 2); platform = policy == 2 ? TEGRA_CLK_INIT_PLATFORM_FPGA : TEGRA_CLK_INIT_PLATFORM_SI;
        c->u.pll_div.default_rate = injected; /* 0 = stock declaration */
        c->ops->init(c);
        if (policy) CHECK(tegra_clk_init_one_from_table(policy_row) == 0);
        CHECK(root_reads == 1 && !pll_div_lock && !p->locked && !c->locked && !tegra_pll_ref.locked);
        u32 v = out_word >> c->reg_shift;
        printf("%lu %u %u %d %u %d %d %d %d %u %u %lu %u", p->u.pll.fixed_rate,p->mul,p->div,
            p->state == ON,out_word,!!(v & PLL_OUT_CLKEN),!!(v & PLL_OUT_RESET_DISABLE),
            !!(v & PLL_OUT_OVERRIDE),c->state == ON,c->mul,c->div,clk_get_rate(c),c->refcnt);
        for (unsigned i=0; i<count; ++i) printf(" %c:%u",events[i].op,events[i].value);
        putchar('\n');
    }
    CHECK(fields == EOF && !ferror(stdin));
    return 0;
}
'''


def _policy_source(kernel):
    """Prefer byte-verified MiCode. A missing object is not a license to relabel another tree."""
    path = 'arch/arm/mach-tegra/common.c'
    env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1', GIT_NO_LAZY_FETCH='1',
               GIT_ALLOW_PROTOCOL='', GIT_NO_REPLACE_OBJECTS='1', GIT_OPTIONAL_LOCKS='0', GIT_TERMINAL_PROMPT='0')

    def git(*args):
        return subprocess.check_output(['git', '-C', kernel, '-c', 'protocol.allow=never', *args],
                                       env=env, timeout=20)

    def blob_id(raw):
        return hashlib.sha1(b'blob ' + str(len(raw)).encode() + bytes(1) + raw).hexdigest()

    # This partial checkout retains the MiCode tree even when some blob bodies are missing.
    # --batch-all-objects enumerates only local objects, with no fetch or repo writes.
    held = set(git('cat-file', '--batch-all-objects', '--unordered', '--batch-check=%(objectname)').splitlines())
    local = kernel / path
    local_bytes = local.read_bytes() if local.is_file() else b''
    for rev, oid in [(REV, BLOBS['common.c']), (COMMUNITY, COMMUNITY_POLICY)]:
        require(git('ls-tree', '--full-tree', rev, '--', path).decode().strip() == '100644 blob ' + oid + '\t' + path,
                'unexpected policy tree member in ' + rev)
        if oid.encode() in held:
            raw = git('cat-file', 'blob', oid)
        elif blob_id(local_bytes) == oid:
            raw = local_bytes
        else:
            continue
        require(blob_id(raw) == oid, 'policy source failed full Git blob check')
        return raw.decode(), {'path': path, 'blob': oid, 'revision': rev, 'sha256': hashlib.sha256(raw).hexdigest()}
    raise ValueError('no authenticated local silicon policy source')


def _source():
    pin = runpy.run_path(str(HERE.parent / 'gpu-controller-claims' / 'native.py'))
    require(pin['REV'] == REV, 'membership helper revision differs')
    src, sources = {}, []
    for name, blob in BLOBS.items():
        if name == 'common.c':
            src[name], info = _policy_source(pin['KERNEL'])
            policy_revision = info['revision']
        else:
            src[name], info = pin['member'](name)
            require(info['blob'] == blob, 'unexpected MiCode blob: ' + name)
            info['revision'] = REV
        sources.append(info)
    clk, core, hdr = 'tegra12_clocks.c', 'clock.c', 'clock.h'

    def frag(name, start, end):
        origin = 'community' if name == 'common.c' and policy_revision != REV else 'MiCode'
        return f'\n#line {start} "{origin}/{name}"\n' + ''.join(src[name].splitlines(True)[start-1:end])

    lookup = re.findall(r'CLK_DUPLICATE\("([^"]+)", "tegra_gk20a\.0", "([^"]+)"\)', src[clk])
    require(lookup == [('gpu_ref', 'PLLG_ref'), ('gbus', 'PLLG_out'), ('pll_p_out5', 'pwr')],
            'unexpected GPU clkdev duplicates')
    table = src['powergate-t12x.c'].split('tegra12x_powergate_partition_info[] = {', 1)[1]
    entry = table.split('[TEGRA_POWERGATE_GPU] = {', 1)[1].split('\n\t},', 1)[0]
    partition = re.findall(r'\.clk_name = "([^"]+)", \.clk_type = (\w+)', entry)
    require(partition == [('gpu_ref', 'CLK_AND_RST'), ('pll_p_out5', 'CLK_ONLY')], 'unexpected GPU partition')
    require('tegra_clk_init_from_table(tegra12x_clk_init_table);' in src['common.c'], 'missing T12 init table use')
    consumers = {'device': 'tegra_gk20a.0', 'lookup': {role: name for name, role in lookup},
                 'gpu_partition': dict(partition)}
    code = ''.join((PREAMBLE, frag(hdr, 58, 86), frag(hdr, 108, 121), frag(hdr, 344, 355), MODEL,
                    frag(clk, 182, 193), frag(clk, 202, 206), frag(clk, 226, 227), frag(clk, 230, 230),
                    frag(clk, 571, 571), frag(clk, 584, 586), frag(clk, 595, 597), frag(clk, 610, 610),
                    frag(clk, 693, 698), frag(clk, 727, 761), frag(core, 141, 159), frag(core, 172, 196),
                    frag(clk, 2185, 2242), frag(clk, 2466, 2470), frag(clk, 2481, 2486),
                    frag(clk, 4151, 4317), frag(clk, 6361, 6387), frag(clk, 6429, 6437),
                    frag(clk, 8531, 8571), '\nstatic struct tegra_clk_init_table policy_row[] = {\n',
                    frag('common.c', 419, 420), '};\n', frag(core, 271, 304), frag(core, 522, 607),
                    DISPATCH, frag(core, 702, 777), RUNNER))
    return code, sources, consumers, policy_revision


# Inputs and expected outcomes are independent of the compiled snippets. Parent control selects
# either the default hardware-controlled frequency table or an override with M=1 and postdiv=2.
ENABLE = 1 << 30
OVERRIDE = 1 << 28
ROOTS = {
    'default_12': (12000000, ENABLE, 408000000, 816, 24),
    'default_13': (13000000, ENABLE, 408000000, 816, 26),
    'default_16_8': (16800000, ENABLE, 408000000, 680, 28),
    'default_19_2': (19200000, ENABLE, 408000000, 680, 32),
    'default_26': (26000000, ENABLE, 408000000, 816, 52),
    'off': (12000000, 0, 408000000, 816, 24),
    'override_204': (12000000, ENABLE | OVERRIDE | (1 << 20) | (34 << 8) | 1, 204000000, 34, 2),
    'override_216': (12000000, ENABLE | OVERRIDE | (1 << 20) | (36 << 8) | 1, 216000000, 36, 2),
    'override_408': (12000000, ENABLE | OVERRIDE | (1 << 20) | (68 << 8) | 1, 408000000, 68, 2),
}
POLICY = {'divider_init': 0, 'divider_then_si_table': 1, 'divider_then_non_si_table': 2}
OPS = {'r': 'read', 'w': 'write', 'b': 'readback', 'd': 'delay_us'}
SEED = 0x2AFFBEEF
# root, input, path, injected object default, expected word after each native RMW. Reads of
# divider-init come AFTER the parent-OFF disable, but BEFORE the optional default-rate RMW.
TRACES = {
    'passive_nondefault': ('default_12', SEED, 'divider_init', 0, ()),
    'same_word_other_root': ('override_204', SEED, 'divider_init', 0, ()),
    'clken_only': ('default_12', 0x06020000, 'divider_init', 0, ()),
    'reset_disable_only': ('default_12', 0x06010000, 'divider_init', 0, ()),
    'parent_off_disables': ('off', SEED, 'divider_init', 0, (SEED & ~0x30000,)),
    'parent_off_same_value_write': ('off', 0x06000000, 'divider_init', 0, (0x06000000,)),
    'synthetic_object_default': ('default_12', 0x22F8CAFE, 'divider_init', 102000000, (0x06FCCAFE,)),
    'synthetic_unachievable_default': ('default_12', SEED, 'divider_init', 1, ()),
    'silicon_408': ('default_12', 0x22F8CAFE, 'divider_then_si_table', 0, (0x22FBCAFE, 0x06FFCAFE)),
    'silicon_204': ('override_204', 0x22F8CAFE, 'divider_then_si_table', 0, (0x22FBCAFE, 0x02FFCAFE)),
    'silicon_216': ('override_216', 0x22F8CAFE, 'divider_then_si_table', 0, (0x22FBCAFE, 0x03FFCAFE)),
    'silicon_matching_rate': ('default_12', 0x06030000, 'divider_then_si_table', 0, (0x06030000,)),
    'non_silicon_row_skipped': ('default_12', 0x22F8CAFE, 'divider_then_non_si_table', 0, ()),
}


def _sample(raw, spec):
    root, seed, mode, injected, writes = spec
    ref, base, hz, root_mul, root_div = ROOTS[root]
    data = raw.split()
    root_rate, mul, div, on = map(int, data[:4])
    require((root_rate, mul, div, on) == (hz, root_mul, root_div, bool(base & ENABLE)), 'unexpected PLLP init')
    root_row = dict(ref_hz=ref, base_word=base, configured_hz=root_rate, multiplier=mul, divisor=div,
                    root_on=bool(on))
    word, en, released, override, local, multiplier, divisor, rate, refs = map(int, data[4:13])
    current, wanted = seed, []
    if on:
        wanted.append(('r', current))
    for updated in writes:
        wanted.extend((('r', current), ('w', updated), ('b', updated), ('d', 2)))
        current = updated
    if not on:
        wanted.append(('r', current))
    got = [(s[0], int(s[2:])) for s in data[13:]]
    require(got == wanted, f'{root}/{mode} word {seed:#x}: native events differ: {got} != {wanted}')
    den = 2 + (current >> 24)
    want = (current, current >> 17 & 1, current >> 16 & 1, current >> 18 & 1,
            (current >> 16 & 3) == 3, 2, den, (hz * 2 + den - 1) // den, mode == 'divider_then_si_table')
    require((word, en, released, override, local, multiplier, divisor, rate, refs) == want,
            f'{root}/{mode} word {seed:#x}: wrong native state or configured rate: {raw}')
    trace = dict(root=root, root_hz=root_rate, parent_on=bool(on), mode=mode, injected_default_hz=injected,
                 seed_word=seed, result_word=word, clock_enable=bool(en), divider_reset_released=bool(released),
                 override=bool(override), local_on=bool(local), multiplier=multiplier, divisor=divisor,
                 configured_hz=rate, consumer_refs=refs, events=[{'op': OPS[k], 'value': v} for k, v in got])
    return root_row, trace


def _input(spec):
    root, seed, mode, injected, _ = spec
    ref, base, *_ = ROOTS[root]
    return f'{ref} {base} {seed} {POLICY[mode]} {injected}\n'


def run(work: Path) -> dict:
    """Check pinned inputs and execute a fresh host verifier under the caller's existing directory."""
    code, sources, consumers, policy_revision = _source()
    noise = [0x00001234, 0x00F8ABCD]
    sweep = [('default_12', (ratio << 24) | (control << 16) | other, 'divider_init', 0, ())
             for ratio in range(256) for control in range(8) for other in noise]
    roots = [(name, 0, 'divider_init', 0, () if name != 'off' else (0,)) for name in ROOTS]
    specs = roots + list(TRACES.values()) + sweep
    with TemporaryDirectory(prefix='native-pwr-', dir=work) as tmp:
        cfile, exe = Path(tmp) / 'model.c', Path(tmp).resolve() / 'model'
        cfile.write_text(code, encoding='utf-8')
        # The original kernel uses signed 1<<31 and 0xFFFF<<16 masks. Preserve its GNU
        # two's-complement mask convention; retain the shift-count and other UBSan checks.
        subprocess.run(['cc', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-fwrapv',
                        '-fsanitize=undefined', '-fno-sanitize=shift-base', '-fno-sanitize-recover=undefined',
                        str(cfile), '-o', str(exe)], check=True, timeout=30)
        output = subprocess.run([str(exe)], text=True, input=''.join(map(_input, specs)),
                                capture_output=True, check=True, timeout=15).stdout.splitlines()
        rejected = {}
        for name, ref, base, fn in [('unknown_reference', 10000000, ENABLE, 'tegra12_pll_clk_init'),
                                    ('unsupported_override_300', 12000000, ENABLE | OVERRIDE | (1 << 20) |
                                     (50 << 8) | 1, 'tegra12_pllp_init_dependencies')]:
            proc = subprocess.run([str(exe)], text=True, input=f'{ref} {base} 0 0 0\n',
                                  capture_output=True, timeout=5)
            require(proc.returncode == 91 and proc.stderr.strip() == 'MiCode BUG: ' + fn, 'missing native rejection')
            rejected[name] = {'ref_hz': ref, 'base_word': base, 'bug_in': fn}
    require(len(output) == 1 + len(specs), 'missing or extra native rows')
    meta = output[0].split()
    require(meta[0] == 'meta', 'missing native clock metadata')
    offset, shift, flags, maximum, en, release, over, ratio, root_off, root_max, fixed, si_rate, default = map(int, meta[1:])
    require((offset, shift, flags, maximum, en, release, over, ratio, root_off, root_max, fixed, si_rate, default)
            == (0x67c, 16, 6, 432000000, 0x20000, 0x10000, 0x40000, 0xff000000, 0xa0, 432000000,
                408000000, 102000000, 0), 'pinned clock declarations differ')
    rows = iter(output[1:])
    root_cases = {spec[0]: _sample(next(rows), spec)[0] for spec in roots}
    traces = {name: _sample(next(rows), spec)[1] for name, spec in TRACES.items()}
    digest = hashlib.sha256()
    reads = writes = on_count = 0
    for spec in sweep:
        _, t = _sample(next(rows), spec)
        digest.update(struct.pack('<7I', t['seed_word'], t['clock_enable'], t['divider_reset_released'],
                                  t['local_on'], t['override'], t['multiplier'], t['divisor']))
        reads += sum(e['op'] == 'read' for e in t['events'])
        writes += sum(e['op'] == 'write' for e in t['events'])
        on_count += t['local_on']
    return {'revision': REV, 'sources': sources,
            'clock': dict(name='pll_p_out5', parent='pll_p', car_offset=offset, halfword_shift=shift,
                          flags=flags, max_hz=maximum, object_default_hz=default, clock_enable_mask=en,
                          reset_disable_mask=release, override_mask=over, ratio_mask=ratio),
            'consumers': consumers,
            'root': dict(name='pll_p', parent='pll_ref', car_offset=root_off, max_hz=root_max,
                         default_fixed_hz=fixed, accepted_fixed_hz=sorted({r['configured_hz'] for r in root_cases.values()}),
                         cases=root_cases, negative_controls=rejected),
            'silicon_init': dict(clock='pll_p_out5', parent='pll_p', requested_hz=si_rate, enabled=True,
                                platform='TEGRA_CLK_INIT_PLATFORM_SI', source_revision=policy_revision,
                                micode_expected_blob=BLOBS['common.c'], micode_policy_verified=policy_revision == REV),
            'snapshot_sweep': dict(parent_hz=fixed, ratio_values=256, control_values=8, unrelated_words=noise,
                                   word_count=len(sweep), reads=reads, writes=writes, on_count=on_count,
                                   sha256_le7u32=digest.hexdigest()),
            'traces': traces,
            'scope': 'Synthetic PLLP_BASE and OUT5 words, supplied reference rates and held SI parent. '
                     'Policy-row traces use the revision identified in silicon_init, which can differ from MiCode. '
                     'Tests legacy Linux classification and configured rate, not a measured clock. '
                     'OUT5 alone supplies local gate/reset, override and divider fields, not parent frequency, '
                     'pulses, GPU PLLG/rail/readiness, consumer ownership or a Windows resource grant.'}


if __name__ == '__main__':
    with TemporaryDirectory(prefix='mocha-pwr-') as workdir:
        print(json.dumps(run(Path(workdir)), indent=2))
