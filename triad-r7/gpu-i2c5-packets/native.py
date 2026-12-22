"""Offline Tegra packet reference. Only a host array receives the driver's TX writes."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


KERNEL = Path(__file__).resolve().parents[2] / '.deps/mocha-touch-kernel-temp'
REV = '79b4898e25fe3b506ff902e182b47068598c838a'
DRIVER = 'drivers/i2c/busses/i2c-tegra.c'
BLOB = '66f370b5e224e5de2b4599d1eb0af9cdaa68db69'
SIZE = 48331
REGS = (0x28, 0x2b, 0x44)


def _source():
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM='1', GIT_NO_LAZY_FETCH='1',
               GIT_NO_REPLACE_OBJECTS='1', GIT_ALLOW_PROTOCOL='', GIT_OPTIONAL_LOCKS='0',
               GIT_TERMINAL_PROMPT='0')
    git = ['git', '-C', KERNEL, '-c', 'protocol.allow=never']
    oid = subprocess.check_output([*git, 'rev-parse', '--verify', f'{REV}:{DRIVER}'],
                                  env=env, text=True).strip()
    if oid != BLOB:
        raise ValueError(f'{DRIVER}: expected {BLOB}, got {oid}')
    data = subprocess.check_output([*git, 'cat-file', 'blob', oid], env=env)
    if len(data) != SIZE or hashlib.sha1(f'blob {len(data)}\0'.encode() + data).hexdigest() != BLOB:
        raise ValueError(f'{DRIVER}: wrong length or Git object contents')
    return data.decode('utf-8').splitlines(keepends=True), {
        'path': DRIVER, 'blob': oid, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
    }


# D markers splice unmodified one-based, inclusive ranges from the verified object.
_HOST = r'''
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FIFO capture: %s\n", #x); exit(1); } } while (0)
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
// D 49-49
// D 62-62
// D 70-72
// D 78-85
// D 100-100
// D 106-120
// D 147-151
// D 153-165
// D 1345-1359

/* Host stand-ins for the Linux message flags tested by the driver. */
#define I2C_M_RD         0x0001
#define I2C_M_TEN        0x0010
#define I2C_M_IGNORE_NAK 0x1000
#define I2C_M_NOSTART    0x4000
struct i2c_msg { u16 addr, flags, len; u8 *buf; };
struct platform_device { int id; };
struct tegra_i2c_dev {
    int cont_id, msg_err, msg_read, msg_add, next_msg_err, next_msg_read, next_msg_add;
    u8 *msg_buf, *next_msg_buf;
    size_t msg_buf_remaining, next_msg_buf_remaining;
    u32 packet_header, payload_size, io_header, next_packet_header, next_payload_size, next_io_header;
    bool is_high_speed_enable, use_single_xfer_complete, msg_complete;
    u16 hs_master_code;
    const struct tegra_i2c_chipdata *chipdata;
    u32 fifo[16], status_upper;
    unsigned nwords, call_start, ncalls;
};
#define BUG() CHECK(0)
#define BUG_ON(x) CHECK(!(x))
#define dev_err(...) ((void)0)
#define barrier() ((void)0)  /* No asynchronous reader of this host array. */
static void i2c_writel(struct tegra_i2c_dev *d, u32 val, unsigned reg) {
    CHECK(reg == I2C_TX_FIFO && d->nwords < sizeof(d->fifo) / sizeof(d->fifo[0]));
    d->fifo[d->nwords++] = val;
}
static u32 i2c_readl(struct tegra_i2c_dev *d, unsigned reg) {
    unsigned used = d->nwords - d->call_start;
    CHECK(reg == I2C_FIFO_STATUS && used <= 8);
    return d->status_upper | ((8 - used) << I2C_FIFO_STATUS_TX_SHIFT);
}
static void i2c_writesl(struct tegra_i2c_dev *d, const u8 *buf, unsigned reg, int n) {
    for (int i = 0; i < n; ++i) {
        u32 val;
        memcpy(&val, buf + i * sizeof(val), sizeof(val));
        i2c_writel(d, val, reg);
    }
}
// D 465-532
// D 710-722
// D 884-927

/* Probe the original success predicate separately, with no data outstanding.
   No IRQ is delivered to the transfer and no RX data is manufactured. */
static void complete(bool *event) { *event = true; }
static bool accepts_status(bool single, u32 status) {
    struct tegra_i2c_dev state = {.use_single_xfer_complete = single}, *i2c_dev = &state;
// D 821-828
    return state.msg_complete;
}
static const char *boolean(bool v) { return v ? "true" : "false"; }

static int tegra_i2c_xfer_msg(struct tegra_i2c_dev *i2c_dev, struct i2c_msg *msg,
        enum msg_end_type end_state, struct i2c_msg *next_msg, enum msg_end_type next_msg_end_state) {
    u32 int_mask;
// D 938-939
    i2c_dev->call_start = i2c_dev->nwords;
// D 944-947
// D 952-990
// D 995-1018
    bool single = i2c_dev->use_single_xfer_complete;
    bool packet = accepts_status(single, I2C_INT_PACKET_XFER_COMPLETE);
    bool all = accepts_status(single, I2C_INT_ALL_PACKETS_XFER_COMPLETE);
    CHECK(!accepts_status(single, 0) && packet == single && all);
    printf("%s{\"word_count\":%u,\"irq_mask\":%u,\"use_single_xfer_complete\":%s,"
           "\"packet_status_alone_completes\":%s,\"all_status_alone_completes\":%s}",
           i2c_dev->ncalls++ ? "," : "", i2c_dev->nwords - i2c_dev->call_start, int_mask,
           boolean(single), boolean(packet), boolean(all));
    return 0; /* End of capture: no unmask, waiting, MMIO, RX or completion of a real transfer. */
}
static int dispatch(struct tegra_i2c_dev *i2c_dev, struct i2c_msg *msgs, int num) {
    int i, ret = 0;
// D 1194-1225
    return ret ? ret : i;
}
#define NTAGS (1 << (PACKET_HEADER0_PACKET_ID_SHIFT - PACKET_HEADER0_CONT_ID_SHIFT))
static void capture(const char *name, int tag, u8 reg, u16 addr, int flags0, int flags1,
                    unsigned len0, bool hs, u32 padding) {
    CHECK(tag >= 0 && tag < NTAGS && len0 <= 2);
    struct platform_device platform = {.id = tag}, *pdev = &platform;
    struct tegra_i2c_dev state = {.chipdata = &tegra124_i2c_chipdata, .is_high_speed_enable = hs,
                                  .hs_master_code = 5, .status_upper = padding}, *i2c_dev = &state;
// D 1498-1498
    u8 buf0[] = {reg, 0x5a}, buf1[] = {0xa5};
    struct i2c_msg msgs[] = {{addr, (u16)flags0, (u16)len0, buf0}, {addr, (u16)flags1, 1, buf1}};
    printf("{\"case\":\"%s\",\"tag\":%d,\"reg\":%u,\"calls\":[", name, tag, (unsigned)reg);
    int ret = dispatch(i2c_dev, msgs, flags1 < 0 ? 1 : 2);
    printf("],\"dispatch_result\":%d,\"words\":[", ret);
    for (unsigned i = 0; i < state.nwords; ++i) printf("%s%u", i ? "," : "", state.fifo[i]);
    puts("]}");
}
int main(void) {
    const u32 one = 1;
    CHECK(*(const u8 *)&one == 1 && sizeof(u32) == BYTES_PER_FIFO_WORD && NTAGS == 16);
    const u8 regs[] = {0x28, 0x2b, 0x44};
    for (int t = 0; t < NTAGS; ++t)
        for (unsigned r = 0; r < sizeof(regs); ++r)
            capture("pair", t, regs[r], 0x58, 0, I2C_M_RD, 1, false, 0);
    capture("standalone_write_stop", 0, 0x28, 0x58, 0, -1, 1, false, 0);
    capture("standalone_read_stop", 0, 0x28, 0x58, I2C_M_RD, -1, 1, false, 0);
    capture("continue_then_write_stop", 0, 0x28, 0x58, 0, I2C_M_NOSTART, 1, false, 0);
    capture("ten_bit_pair", 0, 0x28, 0x2a9, I2C_M_TEN, I2C_M_TEN | I2C_M_RD, 1, false, 0);
    capture("ignore_nak_pair", 0, 0x28, 0x58, I2C_M_IGNORE_NAK, I2C_M_IGNORE_NAK | I2C_M_RD, 1, false, 0);
    capture("high_speed_pair", 0, 0x28, 0x58, 0, I2C_M_RD, 1, true, 0);
    capture("two_byte_pointer", 0, 0x28, 0x58, 0, I2C_M_RD, 2, false, 0);
    capture("status_padding", 0, 0x28, 0x58, 0, I2C_M_RD, 1, false, 0xc0ffee00u);
    capture("empty_first_message", 0, 0x28, 0x58, 0, I2C_M_RD, 0, false, 0);
    return 0;
}
'''


def _host(lines):
    ranges = []

    def splice(match):
        lo, hi = map(int, match.groups())
        if not 1 <= lo <= hi <= len(lines):
            raise ValueError(f'missing source range {lo}-{hi}')
        ranges.append([lo, hi])
        return ''.join(lines[lo - 1:hi]).rstrip('\n')

    text = re.sub(r'^// D (\d+)-(\d+)$', splice, _HOST, flags=re.MULTILINE)
    return text, sorted(ranges)


def _check(actual, expected, label):
    if actual != expected:
        raise ValueError(f'{label}: expected {expected!r}, captured {actual!r}')


def measure(workdir: Path) -> dict:
    """Compile verified driver fragments in temporary storage; return checked FIFO words."""
    lines, source = _source()
    host, source['compiled_ranges'] = _host(lines)
    with tempfile.TemporaryDirectory(dir=workdir, prefix='tegra-fifo-') as tmp:
        scratch = Path(tmp).resolve()
        src, exe = scratch / 'capture.c', scratch / 'capture'
        src.write_text(host, encoding='utf-8')
        subprocess.run(['cc', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror', '-fsanitize=undefined',
                        '-fno-sanitize-recover=undefined', src, '-o', exe], check=True,
                       env={**os.environ, 'TMPDIR': str(scratch)})
        rows = [json.loads(s) for s in subprocess.check_output([exe], text=True).splitlines()]

    def call(n, mask, single):
        return {'word_count': n, 'irq_mask': mask, 'use_single_xfer_complete': single,
                'packet_status_alone_completes': single, 'all_status_alone_completes': True}

    paired = [call(7, 0xed, False)]
    vectors = []
    for row, (tag, reg) in zip(rows[:48], ((t, r) for t in range(16) for r in REGS), strict=True):
        h = 0x10010 | tag << 12
        _check((row['case'], row['tag'], row['reg'], row['dispatch_result']),
               ('pair', tag, reg, 2), 'canonical inputs')
        _check(row['calls'], paired, 'one queued transfer')
        _check(row['words'], [h, 0, 0x100b0, reg, h, 0, 0xa00b0], f'pair {tag}/{reg:#x}')
        vectors.append({'tag': tag, 'reg': reg, 'pointer_words': row['words'][:4],
                        'read_words': row['words'][4:]})

    # These literal checks are independent expectations, not the producer of the returned words.
    h = 0x10010
    expected = {
        'standalone_write_stop': (1, [call(4, 0xec, True)], [h, 0, 0x200b0, 0x28]),
        'standalone_read_stop': (1, [call(3, 0xed, True)], [h, 0, 0xa00b0]),
        'continue_then_write_stop': (2, [call(4, 0xec, True)] * 2,
                                     [h, 0, 0x280b0, 0x28, h, 0, 0x200b0, 0xa5]),
        'ten_bit_pair': (2, paired, [h, 0, 0x502a9, 0x28, h, 0, 0xe02a9]),
        'ignore_nak_pair': (2, paired, [h, 0, 0x2100b0, 0x28, h, 0, 0x2a00b0]),
        'high_speed_pair': (2, paired, [h, 0, 0x4150b0, 0x28, h, 0, 0x4a50b0]),
        'two_byte_pointer': (2, paired, [h, 1, 0x100b0, 0x5a28, h, 0, 0xa00b0]),
        'status_padding': (2, paired, [h, 0, 0x100b0, 0xc0ffee28, h, 0, 0xa00b0]),
        'empty_first_message': (-22, [], []),  # -EINVAL before any FIFO writes
    }
    contrasts = {}
    _check([r['case'] for r in rows[48:]], list(expected), 'contrast coverage')
    for row in rows[48:]:
        name = row['case']
        _check((row['dispatch_result'], row['calls'], row['words']), expected[name], name)
        contrasts[name] = {k: row[k] for k in ('tag', 'reg', 'dispatch_result', 'calls', 'words')}

    return {
        'revision': REV, 'sources': [source], 'vectors': vectors, 'contrasts': contrasts,
        'tag_source': {
            'requested_physical_bus': 'I2C5', 'field': 'header word 0 bits [15:12]',
            'assigned_from': 'i2c_dev->cont_id = pdev->id;', 'assignment_line': 1498,
            'adapter_number': 'DT: of_alias_get_id(of_node, "i2c"); otherwise pdev->id',
            'adapter_number_lines': [[1425, 1431], [1549, 1549]], 'known_board_tag': None,
            'domain': [0, 15], 'note': 'All encodable tags; neither the bus name nor the DT alias proves pdev->id.',
        },
        'canonical': {
            'address_7bit': 0x58, 'pointer_bytes': list(REGS), 'read_length': 1,
            'linux_message_flags': [0, 'I2C_M_RD'], 'end_states': ['MSG_END_REPEAT_START', 'MSG_END_STOP'],
            'high_speed': False, 'packet_id': [1, 1], 'ie': [False, True],
            'sequence': 'Order is FIFO position only. No ordinal is encoded in the packet-ID field.',
            'address_encoding': 'Both I/O headers use 0x58 << 1. The read uses bit 19, not address bit 0.',
            'payload': 'Length minus one. Only the low byte of the pointer word is transmitted; '
                       'its other bytes retain the synthetic FIFO_STATUS upper bytes (zero in canonical cases).',
            'dispatch_lines': [1194, 1225], 'paired_calls': rows[0]['calls'],
        },
        'interrupts': {
            'PACKET_XFER_COMPLETE': 0x80, 'ALL_PACKETS_XFER_COMPLETE': 0x40,
            'status_lines': [821, 828], 'mask_lines': [995, 1018],
            'note': 'Interrupt status/mask bits are not FIFO words. The pair disables single-packet '
                    'completion. The isolated success predicate is tested with zero bytes outstanding.',
        },
        'scope': 'Host TX FIFO capture only; no I2C, MMIO, PMIC value, OS driver, live IRQ or ownership observation.',
    }


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as work:
        print(json.dumps(measure(Path(work)), indent=2))
