"""Run the pinned Mocha/T124 FIFO flush and init against host memory, offline.

python3 -B stock_flush.py [existing-scratch-directory]
No controller access, kernel module, timer, interrupt delivery, or image input.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
KERNEL = ROOT / '.deps/mocha-touch-kernel-temp'
REV = '79b4898e25fe3b506ff902e182b47068598c838a'
PINS = {
    'driver': ('drivers/i2c/busses/i2c-tegra.c', '66f370b5e224e5de2b4599d1eb0af9cdaa68db69'),
    'mocha': ('arch/arm/boot/dts/tegra124-mocha.dts', '68375212bf6446d5daa43391987e446bf2ef2c6c'),
    'pmic': ('arch/arm/boot/dts/tegra124-platforms/tegra124-tn8-pmic-e1736-1000-a00.dtsi',
             '4e15186d5297122ead3e447bc019f2b8f94e319a'),
    'iomap': ('arch/arm/mach-tegra/iomap.h', 'ca65a767e9a246910b04a47fec6ad7833f3f169d'),
    'auxdata': ('arch/arm/mach-tegra/tegra-of-dev-auxdata.h', '7b30d3dc566045bcbad4249c372051dde7f069ce'),
}
DRIVER_SHA256 = 'ea8703dd8dbcf332a47d839203b8d08457c60cc814b830e56a9f11ef4354a597'


def _check(ok, message):
    if not ok:
        raise ValueError(message)


def _sources():
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1', GIT_NO_LAZY_FETCH='1',
               GIT_NO_REPLACE_OBJECTS='1', GIT_ALLOW_PROTOCOL='', GIT_OPTIONAL_LOCKS='0',
               GIT_TERMINAL_PROMPT='0')
    git = ['git', '-C', KERNEL, '-c', 'protocol.allow=never']
    contents, inventory = {}, {}
    for key, (path, pin) in PINS.items():
        oid = subprocess.check_output([*git, 'rev-parse', '--verify', f'{REV}:{path}'], env=env, text=True).strip()
        _check(oid == pin, f'{path}: unexpected object in pinned revision: {oid}')
        copy = KERNEL / path
        raw = copy.read_bytes() if copy.is_file() else b''

        def blob(data):
            return hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest()

        if blob(raw) != oid:
            raw = subprocess.check_output([*git, 'cat-file', 'blob', oid], env=env)
        _check(blob(raw) == oid, f'{path}: wrong source bytes')
        inventory[key] = dict(path=path, blob=oid, sha256=hashlib.sha256(raw).hexdigest(), bytes=len(raw))
        contents[key] = raw.decode('utf-8').splitlines(keepends=True)
    _check(inventory['driver']['sha256'] == DRIVER_SHA256, 'incorrect pinned driver digest')
    return contents, inventory


# Verbatim ranges from the driver; #line also lets the memory backend distinguish
# driver call sites and wrapper readbacks, even for repeated reads at one address.
_HOST = r'''
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t u8;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"stock flush fixture: %s:%d: %s",__FILE__,__LINE__,#x); fputc(10,stderr); exit(1); } } while (0)
// OEM 49-89
// OEM 100-120
// OEM 131-137
// OEM 147-165
// OEM 1345-1359
#define HZ 1000u
#define I2C_M_RD 1
#define I2C_M_TEN 0x10
#define I2C_M_IGNORE_NAK 0x1000
struct i2c_msg { u16 addr, flags, len; u8 *buf; };
struct tegra_i2c_dev {
    unsigned long base, bus_clk_rate;
    const struct tegra_i2c_chipdata *chipdata;
    int div_clk, fast_clk, dvfs_ref_clk, dvfs_soc_clk, irq, cont_id;
    bool is_dvc, needs_cl_dvfs_clock, irq_disabled, is_high_speed_enable, use_single_xfer_complete;
    u16 clk_divisor_non_hs_mode, hs_master_code, slave_addr;
    int msg_complete, msg_read, msg_err, msg_add;
    u8 *msg_buf;
    size_t msg_buf_remaining;
    u32 packet_header, payload_size, io_header;
};
enum { FLUSH, INIT, PREFIX, CAPTURE_END = 317 };
struct plan {
    const char *name;
    int mode, tx_at, rx_at, load_at, other_at, pre_ticks, fail_clock, latent, irq_disabled, len;
    u32 start;
};
struct event {char op; unsigned site, reg; u32 val;};
struct state {
    const struct plan *p;
    u32 bank[0x90 / 4], now, flush_at, config_at;
    unsigned site, n_events, n_writes, readbacks, mask_polls[4], cfg_polls, cfg_other_polls;
    unsigned flush_sleeps, cfg_sleeps, flush_warn, cfg_warn, flush_eq, cfg_eq;
    long long flush_deadline, cfg_deadline;
    unsigned clock_on, clock_off, reset_on, reset_off, delay_us, irq_enable, tx_words;
    unsigned busy_reads, irq_status_reads, fifo_status_reads;
    int pending_reg;
    bool irq_in_flight;  /* External label; no emulated handler runs. */
    struct event prefix[8], writes[20];
};
static struct state f;
#define REG(r) f.bank[(r) / 4]
static void log_mmio(char op, unsigned reg, u32 value) {
    struct event e = {op, f.site, reg, value};
    if (f.n_events < 8) f.prefix[f.n_events] = e;
    ++f.n_events;
    if (op == 'W') { CHECK(f.n_writes < 20); f.writes[f.n_writes++] = e; }
}
static bool due(int at, u32 elapsed) { return at >= 0 && elapsed >= (u32)at; }
static u32 raw_read(unsigned long r, int origin) {
    CHECK((r % 4) == 0 && r < sizeof(f.bank));
    if (origin == 279) {
        CHECK(f.pending_reg == (int)r); f.pending_reg = -1; ++f.readbacks;
    } else {
        CHECK(origin == 284 && f.pending_reg == -1);
        if (f.site == 413) {
            CHECK(r == I2C_FIFO_CONTROL);
            u32 t = f.now - f.flush_at;
            if (due(f.p->tx_at,t)) REG(r) &= ~I2C_FIFO_CONTROL_TX_FLUSH;
            if (due(f.p->rx_at,t)) REG(r) &= ~I2C_FIFO_CONTROL_RX_FLUSH;
            ++f.mask_polls[REG(r) & 3];
        } else if (f.site == 692) {
            CHECK(r == I2C_CONFIG_LOAD);
            u32 t = f.now - f.config_at;
            if (due(f.p->load_at,t)) REG(r) &= ~I2C_MSTR_CONFIG_LOAD;
            if (due(f.p->other_at,t)) REG(r) &= ~I2C_SLV_CONFIG_LOAD;
            ++f.cfg_polls;
            if (REG(r) && !(REG(r) & I2C_MSTR_CONFIG_LOAD)) ++f.cfg_other_polls;
        }
    }
    f.busy_reads += r == I2C_STATUS;
    f.irq_status_reads += r == I2C_INT_STATUS;
    f.fifo_status_reads += r == I2C_FIFO_STATUS;
    log_mmio(origin == 279 ? 'P' : 'R',r,REG(r));
    return REG(r);
}
static void raw_write(u32 val, unsigned long r, int origin) {
    CHECK(origin == 275 && r % 4 == 0 && r < sizeof(f.bank) && f.pending_reg == -1);
    REG(r) = val;
    if (r == I2C_TX_FIFO) ++f.tx_words;
    else f.pending_reg = (int)r;
    if (f.site == 411) f.flush_at = f.now;
    if (f.site == 691) {
        f.config_at = f.now;
        if (f.p->other_at) REG(r) |= I2C_SLV_CONFIG_LOAD;
    }
    log_mmio('W',r,val);
}
#define readl(r) raw_read((r),__LINE__)
#define writel(v,r) raw_write((v),(r),__LINE__)
// OEM 264-285
static u32 read_at(struct tegra_i2c_dev *d, unsigned long r, unsigned site) {
    f.site = site; return i2c_readl(d,r);
}
static void write_at(struct tegra_i2c_dev *d, u32 val, unsigned long r, unsigned site) {
    f.site = site; i2c_writel(d,val,r);
}
#define i2c_readl(d,r) read_at((d),(r),__LINE__)
#define i2c_writel(d,v,r) write_at((d),(v),(r),__LINE__)
#define jiffies ((unsigned long)f.now)
static bool after32(u32 a, u32 b, unsigned site) {
    CHECK(site == 415 || site == 693);
    if (site == 415) { f.flush_eq += a == b; f.flush_deadline = (u32)(b - f.p->start); }
    else { f.cfg_eq += a == b; f.cfg_deadline = (u32)(b - f.p->start); }
    return ((b - a) >> 31) != 0; /* ARM32 strict wrap-safe time_after, short intervals. */
}
#define time_after(a,b) after32((u32)(a),(u32)(b),__LINE__)
static void sleep_ms(unsigned ms, unsigned site) {
    CHECK(ms == 1 && (site == 419 || site == 697));
    if (site == 419) ++f.flush_sleeps; else ++f.cfg_sleeps;
    CHECK(f.flush_sleeps + f.cfg_sleeps <= 3000); ++f.now;
}
#define msleep(ms) sleep_ms((ms),__LINE__)
static void warning(int site) {
    if (site == 416) ++f.flush_warn; else { CHECK(site == 694); ++f.cfg_warn; }
}
#define dev_warn(dev,...) warning(__LINE__)
#define dev_err(...) ((void)0)
// OEM 406-422
static int clk_prepare_enable(int id) {
    CHECK(id == 1); ++f.clock_on; f.now += f.p->pre_ticks; return f.p->fail_clock ? -EIO : 0;
}
static void clk_disable_unprepare(int id) { CHECK(id == 1); ++f.clock_off; }
static void clk_set_rate(int id, unsigned long rate) { CHECK(id == 1 && rate == 20800000); }
#define tegra_periph_reset_assert(id) do { CHECK((id) == 1); ++f.reset_on; } while (0)
#define tegra_periph_reset_deassert(id) do { CHECK((id) == 1); ++f.reset_off; } while (0)
#define udelay(us) do { CHECK((us) == 2); f.delay_us += (us); } while (0)
#define tegra_dvc_init(d) CHECK(0)
#define enable_irq(i) do { CHECK((i) == 7); ++f.irq_enable; } while (0)
// OEM 553-709
#define INIT_COMPLETION(c) ((c) = 0)
#define spin_lock_irqsave(lock,flags) ((void)(flags))
/* Prefix ends after the third actual header write. No fake successful transfer. */
// OEM 929-988
    (void)sizeof(int_mask); (void)sizeof(ret); (void)timeout; (void)next_msg_end_state;
    return CAPTURE_END;
}
static void events(const struct event *a, unsigned n) {
    putchar('[');
    for (unsigned i = 0; i < n; ++i)
        printf("%s[\"%c\",%u,%u,%u]",i ? "," : "",a[i].op,a[i].site,a[i].reg,a[i].val);
    putchar(']');
}
static void run(const struct plan *p) {
    memset(&f,0,sizeof(f)); f.p = p; f.now = p->start; f.pending_reg = -1;
    f.flush_deadline = f.cfg_deadline = -1;
    f.irq_in_flight = (p->latent & 4) != 0;
    REG(I2C_FIFO_CONTROL) = 0xe4;
    REG(I2C_INT_MASK) = 0xec;
    REG(I2C_STATUS) = (p->latent & 1) ? I2C_STATUS_BUSY : 0;
    REG(I2C_INT_STATUS) = (p->latent & 2) ? I2C_INT_ALL_PACKETS_XFER_COMPLETE : 0;
    struct tegra_i2c_dev dev = {.chipdata = &tegra124_i2c_chipdata, .div_clk = 1, .irq = 7,
        .irq_disabled = p->irq_disabled, .slave_addr = 0xfc, .bus_clk_rate = 100000,
        .clk_divisor_non_hs_mode = tegra124_i2c_chipdata.clk_divisor_std_fast_mode};
    u8 placeholder = 0;
    struct i2c_msg msg = {.addr=0x58,.flags=I2C_M_RD,.len=p->len,.buf=&placeholder};
    int rc = p->mode == INIT ? tegra_i2c_init(&dev) : p->mode == FLUSH ? tegra_i2c_flush_fifos(&dev)
             : tegra_i2c_xfer_msg(&dev,&msg,MSG_END_STOP,NULL,MSG_END_STOP);
    CHECK(f.pending_reg == -1 && f.readbacks + f.tx_words == f.n_writes);
    CHECK(f.irq_in_flight == ((p->latent & 4) != 0));
    CHECK(!f.busy_reads && !f.irq_status_reads && !f.fifo_status_reads && !placeholder);
    CHECK(REG(I2C_STATUS) == ((p->latent & 1) ? I2C_STATUS_BUSY : 0));
    CHECK(REG(I2C_INT_STATUS) == ((p->latent & 2) ? I2C_INT_ALL_PACKETS_XFER_COMPLETE : 0));
    printf("{\"id\":\"%s\",\"rc\":",p->name);
    if (rc == CAPTURE_END) printf("null"); else printf("%d",rc);
    printf(",\"elapsed_ticks\":%u,\"flush_polls_by_mask\":[%u,%u,%u,%u],\"config_polls\":%u,"
           "\"config_only_other_bit_polls\":%u,\"sleeps_1ms\":[%u,%u],\"warnings\":[%u,%u],"
           "\"checked_deadline_ticks\":[%lld,%lld],\"at_equality_checks\":[%u,%u],"
           "\"clock_enable_disable\":[%u,%u],\"reset_assert_us_deassert\":[%u,%u,%u],"
           "\"irq_reenables\":%u,\"irq_disabled_at_end\":%d,\"tx_header_writes\":%u,"
           "\"posted_readbacks\":%u,\"mmio_events\":%u,\"writes\":",
           (u32)(f.now-p->start),f.mask_polls[0],f.mask_polls[1],f.mask_polls[2],f.mask_polls[3],
           f.cfg_polls,f.cfg_other_polls,f.flush_sleeps,f.cfg_sleeps,f.flush_warn,f.cfg_warn,
           f.flush_deadline,f.cfg_deadline,f.flush_eq,f.cfg_eq,f.clock_on,f.clock_off,
           f.reset_on,f.delay_us,f.reset_off,f.irq_enable,(int)dev.irq_disabled,f.tx_words,f.readbacks,f.n_events);
    events(f.writes,f.n_writes);
    if (f.n_events <= 8) { printf(",\"complete_mmio\":"); events(f.prefix,f.n_events); }
    puts("}");
}
int main(void) {
    CHECK(ETIMEDOUT == 110 && EINVAL == 22 && EIO == 5);
    const struct plan cases[] = {
// CASES
    };
    for (unsigned i=0; i<sizeof(cases)/sizeof(cases[0]); ++i) run(cases+i);
    return 0;
}
'''


def _plan(name, mode, tx=0, rx=0, load=0, other=0, pre=0, fail_clock=0,
          latent=0, irq_disabled=0, length=1, start=0):
    return (name, mode, tx, rx, load, other, pre, fail_clock, latent, irq_disabled, length, start)


_PLANS = [
    _plan('clear', 'FLUSH'),
    _plan('clear_bus_busy', 'FLUSH', latent=1),
    _plan('clear_irq_latched', 'FLUSH', latent=2),
    _plan('clear_irq_in_flight', 'FLUSH', latent=4),
    _plan('tx_lags_rx', 'FLUSH', tx=3, rx=1),
    _plan('rx_lags_tx', 'FLUSH', tx=1, rx=3),
    _plan('rx_stuck', 'FLUSH', rx=-1),
    _plan('tx_stuck_across_wrap', 'FLUSH', tx=-1, start=0xfffffff0),
    _plan('clear_at_deadline', 'FLUSH', rx=1000),
    _plan('clear_first_poll_past_deadline', 'FLUSH', rx=1001),
    _plan('init_ok', 'INIT', tx=2, load=2, other=3, irq_disabled=1),
    _plan('init_flush_stuck_load_ok', 'INIT', tx=-1, rx=-1, irq_disabled=1),
    _plan('init_flush_and_load_stuck', 'INIT', tx=-1, rx=-1, load=-1, irq_disabled=1),
    _plan('init_load_stuck', 'INIT', load=-1, irq_disabled=1),
    _plan('init_earlier_load_deadline', 'INIT', tx=2, other=-1, pre=999, irq_disabled=1),
    _plan('init_clock_enable_fails', 'INIT', fail_clock=1),
    _plan('xfer_zero_len', 'PREFIX', length=0),
    _plan('xfer_flush_ok', 'PREFIX'),
    _plan('xfer_flush_stuck', 'PREFIX', tx=-1, rx=-1),
]


def _native(lines, workdir):
    ranges = []

    def splice(match):
        lo, hi = map(int, match.groups())
        _check(1 <= lo <= hi <= len(lines), 'source range outside file')
        ranges.append([lo, hi])
        return f'#line {lo} "i2c-tegra.c"' + chr(10) + ''.join(lines[lo-1:hi]) + '#line 1 "host-fixture"'

    program = re.sub(r'^// OEM ([0-9]+)-([0-9]+)$', splice, _HOST, flags=re.M)
    plans = ['    {' + ','.join([json.dumps(name), mode, *map(str, vals)]) + '},'
             for name, mode, *vals in _PLANS]
    program = program.replace('// CASES', chr(10).join(plans))
    with tempfile.TemporaryDirectory(dir=workdir, prefix='stock-flush-') as tmp:
        exe = Path(tmp).resolve() / 'stock-flush'
        # Use stdin: no copy of the driver is installed, and no artifact survives the run.
        subprocess.run(['cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-x', 'c', '-', '-o', exe],
                       input=program, text=True, check=True, cwd=tmp, timeout=30)
        records = subprocess.check_output([exe], text=True, cwd=tmp, timeout=5).splitlines()
    return [json.loads(line) for line in records], sorted(ranges)


def _verify(rows):
    _check([r['id'] for r in rows] == [p[0] for p in _PLANS], 'missing or extra native case')
    by_id = {r['id']: r for r in rows}

    def expect(name, **fields):
        for key, expected in fields.items():
            got = by_id[name][key]
            _check(got == expected, f'{name}.{key}: expected {expected}, got {got}')

    ctrl = 0x5c
    immediate = [['R', 409, ctrl, 0xe4], ['W', 411, ctrl, 0xe7],
                 ['P', 411, ctrl, 0xe7], ['R', 413, ctrl, 0xe4]]
    for name in ('clear', 'clear_bus_busy', 'clear_irq_latched', 'clear_irq_in_flight'):
        expect(name, rc=0, complete_mmio=immediate, elapsed_ticks=0, posted_readbacks=1)
    expect('tx_lags_rx', rc=0, flush_polls_by_mask=[1, 0, 2, 1], sleeps_1ms=[3, 0])
    expect('rx_lags_tx', rc=0, flush_polls_by_mask=[1, 2, 0, 1], sleeps_1ms=[3, 0])
    for name, hist in [('rx_stuck', [0, 1002, 0, 0]), ('tx_stuck_across_wrap', [0, 0, 1002, 0])]:
        expect(name, rc=-110, flush_polls_by_mask=hist, sleeps_1ms=[1001, 0], warnings=[1, 0],
               checked_deadline_ticks=[1000, -1], at_equality_checks=[1, 0])
    expect('clear_at_deadline', rc=0, sleeps_1ms=[1000, 0], at_equality_checks=[0, 0], warnings=[0, 0])
    expect('clear_first_poll_past_deadline', rc=0, sleeps_1ms=[1001, 0], at_equality_checks=[1, 0], warnings=[0, 0])
    init_writes = [[660, 0, 0x2c00], [661, 0x64, 0], [669, 0x6c, 0x190002],
                   [674, 0x20, 6], [675, 0x2c, 0xfc], [676, 0x30, 0],
                   [682, ctrl, 0xe0], [557, 0x20, 6], [562, 0x2c, 0xfc], [563, 0x30, 0],
                   [411, ctrl, 0xe3], [691, 0x8c, 1]]
    for name in ('init_ok', 'init_flush_stuck_load_ok', 'init_flush_and_load_stuck',
                 'init_load_stuck', 'init_earlier_load_deadline'):
        expect(name, writes=[['W', *w] for w in init_writes], reset_assert_us_deassert=[1, 2, 1],
               posted_readbacks=len(init_writes))
    expect('init_ok', rc=0, config_polls=4, config_only_other_bit_polls=1, sleeps_1ms=[2,3],
           warnings=[0,0], clock_enable_disable=[1,1], irq_reenables=1, irq_disabled_at_end=0)
    expect('init_flush_stuck_load_ok', rc=-110, config_polls=1, sleeps_1ms=[1001,0], warnings=[1,0],
           clock_enable_disable=[1,1], irq_reenables=1, irq_disabled_at_end=0)
    expect('init_flush_and_load_stuck', rc=-110, config_polls=1, sleeps_1ms=[1001,0], warnings=[1,1],
           clock_enable_disable=[1,0], irq_reenables=0, irq_disabled_at_end=1)
    expect('init_load_stuck', rc=-110, config_polls=1002, sleeps_1ms=[0,1001], warnings=[0,1],
           checked_deadline_ticks=[-1,1000], clock_enable_disable=[1,0], irq_reenables=0)
    expect('init_earlier_load_deadline', rc=-110, elapsed_ticks=1001, checked_deadline_ticks=[1999,1000],
           config_only_other_bit_polls=1, sleeps_1ms=[2,0], warnings=[0,1], clock_enable_disable=[1,0])
    expect('init_clock_enable_fails', rc=-5, writes=[], reset_assert_us_deassert=[0,0,0], config_polls=0)
    expect('xfer_zero_len', rc=-22, complete_mmio=[], tx_header_writes=0)
    for name, sleeps, warn in [('xfer_flush_ok', 0, 0), ('xfer_flush_stuck', 1001, 1)]:
        expect(name, rc=None, tx_header_writes=3, posted_readbacks=1, sleeps_1ms=[sleeps,0], warnings=[warn,0])
        _check([w[1:3] for w in by_id[name]['writes']] == [[411,ctrl],[958,0x50],[961,0x50],[987,0x50]],
               f'{name}: unexpected TX or flush write sequence')


def measure(workdir: Path) -> dict:
    """Return deterministic source, native traces, counts and boundaries. Use caller-owned scratch only."""
    source, inventory = _sources()
    rows, compiled = _native(source['driver'], workdir)
    _verify(rows)

    def lines_with(text):
        return [n for n, line in enumerate(source['driver'], 1) if text in line]

    flush_callers = lines_with('tegra_i2c_flush_fifos(i2c_dev)')
    init_callers = lines_with('tegra_i2c_init(i2c_dev)')
    _check(flush_callers == [687, 941] and init_callers == [1068, 1113, 1524, 1633], 'caller inventory changed')
    board_ranges = {'mocha': [[3,6],[13,17]], 'pmic': [[76,79]], 'iomap': [[598,599]], 'auxdata': [[39,44]]}
    for key, ranges in board_ranges.items():
        inventory[key]['ranges'] = ranges
    for name, line, token in [('mocha',6,'tegra124-tn8-pmic-e1736-1000-a00.dtsi'),
                              ('mocha',15,'"nvidia,mocha", "nvidia,tegra124"'),
                              ('pmic',76,'i2c@7000d000'), ('pmic',79,'reg = <0x58>'),
                              ('iomap',598,'0x7000D000'), ('auxdata',44,'"nvidia,tegra124-i2c", 0x7000d000')]:
        _check(token in source[name][line-1], f'{name}:{line}: board binding mismatch')
    spans = {'native_inclusive': compiled, 'registers': [[51,85],[131,134]], 'posted_readback': [264,285],
             'flush': [406,422], 'init': [638,709], 'flush_call_sites': flush_callers,
             'xfer_setup': [929,1028], 'completion_timeout': [[47,47],[1058,1076]],
             'xfer_error_reinit': [1095,1163], 'master_xfer_return': [1194,1233], 'init_call_sites': init_callers,
             'probe': [1524,1535], 'resume': [[1255,1265],[1626,1659]],
             't124_selection': [[1296,1302],[1345,1368],[1416,1425],[1461,1462],[1498,1511]],
             'irq_path_not_flush': [[729,745],[780,792],[816,828],[853,881]]}
    for row, (name, mode, tx, rx, load, other, pre, fail, latent, irq_disabled, length, start) in zip(rows, _PLANS):
        row['input'] = {'entry': mode, 'tx_rx_clear_at': [tx,rx]}
        if mode == 'INIT':
            row['input'].update(config_master_other_clear_at=[load,other], clock_setup_ticks=pre,
                                inject_clock_failure=bool(fail), irq_disabled=bool(irq_disabled))
        if mode == 'PREFIX':
            row['input']['msg_len'] = length
        if start:
            row['input']['start_jiffies_u32'] = start
        row['input']['extra_state'] = {0: None, 1: 'STATUS.BUSY', 2: 'INT_STATUS.ALL_PACKETS_XFER_COMPLETE',
                                       4: 'external IRQ handler in flight (label only)'}[latent]
    return {
        'schema': 'mocha.i2c5.stock-flush.v1', 'revision': REV, 'sources': inventory, 'spans': spans,
        'facts': {
            'board': 'Source links Mocha to PMIC@58 under I2C5@7000d000; T124 auxdata has NULL platform data. '
                     'On OF binding nvidia,tegra124-i2c selects tegra148 chipdata via the tegra124 alias, '
                     'has_config_load_reg=true, not the nvidia,tegra20-i2c-dvc layout.',
            'flush': 'RMW FIFO_CONTROL +0x5c with TX bit1 | RX bit0 (=3), preserve unrelated bits. '
                     'Scalar writes except TX_FIFO +0x50 read back the same register (result discarded). '
                     'Then poll immediately; either bit set: timeout only strictly after flush-entry jiffies+HZ, '
                     'else msleep(1). Both clear returns 0 even if sampled after deadline. Stuck: warn/-ETIMEDOUT.',
            'init': 'Init-entry jiffies+HZ; enable clock, assert reset, udelay(2), deassert, program CNFG '
                    'and INT_MASK=0, clock rate/divisor, non-DVC slave registers, FIFO triggers TX=7/RX=0, '
                    'slave init, flush. Any flush error sets err=-ETIMEDOUT, not an immediate return. '
                    'Write CONFIG_LOAD +0x8c master bit0=1; poll whole register !=0 using init-entry deadline '
                    'and msleep(1). Early config timeout returns -ETIMEDOUT before clock disable or conditional '
                    'IRQ re-enable. Otherwise disable clocks, re-enable IRQ if previously disabled, return err.',
            'xfer': 'Reject zero-length before flush (-EINVAL). For nonempty messages ignore flush return; '
                    'initialize state and send headers. Prefix capture ends after the three header writes. '
                    'A later wait_for_completion_timeout uses a separate 1000ms conversion; on wait timeout '
                    'mask then call init (return ignored) and return -ETIMEDOUT. Other transfer-error recovery '
                    'also ignores init result; any resulting errno is not propagated from the start-of-msg flush.',
            'other_callers': 'Probe propagates init failure before IRQ request. Inner noirq resume returns init '
                             'error before clearing is_suspended; outer noirq wrapper returns 0, PM notifier '
                             'returns NOTIFY_OK, both ignoring inner return. Master xfer returns ret ?: i.',
            'not_observed': 'FIFO_CONTROL clear is not FIFO occupancy, bus idle/STOP, interrupt ack, mask/drain '
                            'of an ISR already in flight, PMIC value, or handoff permission. Flush does not read '
                            'FIFO_STATUS/STATUS/INT_STATUS or wait for an ISR; init writing zero to INT_MASK is '
                            'not synchronization. ISR status read/ack and BUSY checks are separate paths.'},
        'counts': {'cases': len(rows), 'flush_only': sum(p[1]=='FLUSH' for p in _PLANS),
                   'init': sum(p[1]=='INIT' for p in _PLANS), 'xfer_prefix': sum(p[1]=='PREFIX' for p in _PLANS),
                   'flush_warnings': sum(r['warnings'][0] for r in rows),
                   'config_warnings': sum(r['warnings'][1] for r in rows),
                   'flush_call_sites': len(flush_callers), 'init_call_sites': len(init_callers)},
        'trace_key': {'events': '[op,driver call-site line,byte offset,value]; P = discarded posted read at 279.',
                      'pairs': 'sleeps_1ms/warnings/checked_deadline_ticks/at_equality_checks = [flush,config]; '
                               '-1 deadline means never checked. Deadlines are relative to case entry.',
                      'schedules': 'Synthetic HZ=1000, each msleep(1) advances one 32-bit tick. Clear times are '
                                   'ticks since corresponding request; -1=stuck. Other=0 means no extra bit.',
                      'polls': 'flush_polls_by_mask indexes sampled FIFO_CONTROL & 3: [clear,RX,TX,both].',
                      'capture': 'rc=null means intentional capture end at 988, not a transfer return code.'},
        'cases': rows,
        'limits': ['These are MiCode Linux source paths, not an execution of a shipped ARM binary or Windows driver.',
                   'All registers, clear schedules, sticky IRQ status, in-flight label, clocks, reset, locks and '
                   'delays are host stand-ins. No scheduler, interrupt handler, wire, FIFO silicon or device runs.',
                   'Counts are for the chosen inputs, not Linux wakeup guarantees. Prefix uses a synthetic '
                   'nonnegative controller tag and stops before any actual receive/completion. No handoff proof.'],
    }


if __name__ == '__main__':
    import sys
    scratch = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    print(json.dumps(measure(scratch), indent=2, sort_keys=True))
