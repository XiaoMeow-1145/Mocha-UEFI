"""Host-only Tegra124 queued-read study for Mocha ARM32 15035. No device access."""
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile


_R57 = Path(__file__).resolve().parents[1] / 'gpu-i2c5-packets/native.py'
_REV = '79b4898e25fe3b506ff902e182b47068598c838a'
_DRIVER = 'drivers/i2c/busses/i2c-tegra.c'
_BLOB = '66f370b5e224e5de2b4599d1eb0af9cdaa68db69'
_SHA256 = 'ea8703dd8dbcf332a47d839203b8d08457c60cc814b830e56a9f11ef4354a597'

# D markers insert unedited, one-based inclusive ranges from the verified blob.
# All register addresses here are switch labels: no MMIO, OS interrupt, or timer.
_HOST = r'''
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef int irqreturn_t;
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"fixture: %s:%d: %s\n",__FILE__,__LINE__,#x); exit(1); } } while (0)
// D 49-49
// D 55-56
// D 62-85
// D 100-104
// D 106-120
// D 147-165
// D 1345-1359
#define I2C_M_RD 0x0001
#define I2C_M_TEN 0x0010
#define I2C_M_IGNORE_NAK 0x1000
struct i2c_msg { u16 addr, flags, len; u8 *buf; };
struct tegra_i2c_dev {
    u8 *msg_buf, *next_msg_buf;
    size_t msg_buf_remaining, next_msg_buf_remaining;
    int msg_err, msg_read, msg_add, next_msg_err, next_msg_read, next_msg_add;
    u32 packet_header, payload_size, io_header, next_packet_header, next_payload_size, next_io_header;
    const struct tegra_i2c_chipdata *chipdata;
    int cont_id, is_dvc, msg_complete, irq_disabled;
    bool use_single_xfer_complete, is_high_speed_enable;
    u16 hs_master_code;
    /* Recording fixtures. frame[0] and frame[length+1..] are canaries. */
    u8 frame[10];
    unsigned length, ntx, head, tail;
    u32 tx[8], rx[8], mask, status, controller_status;
    int ack, final_header_saw_write, unmask_saw_read;
};

/* Negative fixtures declare their expected source guard in advance. Stop that
   ISR at the guard; never invoke a kernel BUG or run the following statement. */
static int expected_guard, guard_line, wake_line;
static int guarded(int line) {
    CHECK(line == expected_guard && (line == 799 || line == 822 || line == 826));
    guard_line = line;
    return -1;
}
#define BUG() return guarded(__LINE__)
#define BUG_ON(x) do { if (x) BUG(); } while (0)
#define IRQ_HANDLED 1
#define unlikely(x) (x)
#define INIT_COMPLETION(c) ((c) = 0)
#define complete(p) do { ++*(p); wake_line = __LINE__; } while (0)
#define spin_lock_irqsave(l,f) ((void)(f))
#define spin_unlock_irqrestore(l,f) ((void)(f))
#define barrier() ((void)0)
#define dev_dbg(...) ((void)0)
#define dev_err(...) ((void)0)
#define disable_irq_nosync(i) ((void)0)
#define dvc_writel(...) CHECK(0)        /* DVC paths excluded on this fixture */
#define dvc_i2c_mask_irq(...) CHECK(0)
static u32 i2c_readl(struct tegra_i2c_dev *d, unsigned reg) {
    switch (reg) {
    case I2C_FIFO_STATUS: return ((8 - d->ntx) << I2C_FIFO_STATUS_TX_SHIFT) | (d->tail - d->head);
    case I2C_RX_FIFO: CHECK(d->head < d->tail); return d->rx[d->head++];
    case I2C_INT_STATUS: return d->status;
    case I2C_STATUS: return d->controller_status;
    case I2C_INT_MASK: return d->mask;
    default: CHECK(0); return 0;
    }
}
static void i2c_readsl(struct tegra_i2c_dev *d, u8 *buf, unsigned reg, int n) {
    CHECK(reg == I2C_RX_FIFO && n >= 0 && (unsigned)n <= d->tail - d->head);
    CHECK(buf == d->frame + 1 + (d->length - d->msg_buf_remaining));
    CHECK((size_t)n * sizeof(u32) <= d->msg_buf_remaining);
    for (int i = 0; i < n; i++) {
        u32 word = i2c_readl(d, reg);
        memcpy(buf + i * sizeof(word), &word, sizeof(word));
    }
}
static void i2c_writel(struct tegra_i2c_dev *d, u32 val, unsigned reg) {
    switch (reg) {
    case I2C_TX_FIFO:
        CHECK(d->ntx < 8);
        d->tx[d->ntx++] = val;
        if (d->ntx == 7) /* Last header write, inside OEM line 924. */
            d->final_header_saw_write = !d->msg_read && !d->msg_buf_remaining &&
                d->next_msg_read && d->next_msg_buf == d->frame + 1 &&
                d->next_msg_buf_remaining == d->length && !d->mask;
        break;
    case I2C_INT_MASK:
        if (!d->mask && val) /* First unmask, called at OEM line 1022. */
            d->unmask_saw_read = d->msg_read && d->msg_buf == d->frame + 1 &&
                d->msg_buf_remaining == d->length;
        d->mask = val;
        break;
    case I2C_INT_STATUS:
        CHECK(d->ack == -1 && val == d->status);
        d->ack = (int)val;
        d->status &= ~val; /* Memory stand-in for acknowledging sampled bits. */
        break;
    default: CHECK(0);
    }
}
static void i2c_writesl(struct tegra_i2c_dev *d, const u8 *buf, unsigned reg, int n) {
    for (int i = 0; i < n; i++) {
        u32 word;
        memcpy(&word, buf + i * sizeof(word), sizeof(word));
        i2c_writel(d, word, reg);
    }
}
// D 392-404
// D 424-463
// D 465-532
// D 710-832
/* 833-852: only dev_dbg dumps, no transfer decisions. */
// D 853-882
// D 884-927
static int queue(struct tegra_i2c_dev *i2c_dev, struct i2c_msg *msg, enum msg_end_type end_state,
                 struct i2c_msg *next_msg, enum msg_end_type next_msg_end_state) {
    u32 int_mask;
    unsigned long flags = 0;
// D 938-939
    /* Start with empty memory FIFOs: no flush, clock, or power management. */
// D 944-990
// D 995-1022
    return 0;
}
#define F(k) printf(",\"" #k "\":%u", (unsigned)(k))
static void constants(void) {
    printf("{\"BYTES_PER_FIFO_WORD\":%u", (unsigned)BYTES_PER_FIFO_WORD);
    F(I2C_INT_RX_FIFO_DATA_REQ); F(I2C_INT_TX_FIFO_DATA_REQ); F(I2C_INT_ARBITRATION_LOST);
    F(I2C_INT_NO_ACK); F(I2C_INT_RX_FIFO_UNDERFLOW); F(I2C_INT_TX_FIFO_OVERFLOW);
    F(I2C_INT_ALL_PACKETS_XFER_COMPLETE); F(I2C_INT_PACKET_XFER_COMPLETE); F(I2C_INT_BUS_CLEAR_DONE);
    F(I2C_STATUS_BUSY); F(I2C_FIFO_STATUS_RX_MASK); F(I2C_FIFO_STATUS_RX_SHIFT);
    F(I2C_ERR_NO_ACK); F(I2C_ERR_ARBITRATION_LOST); F(I2C_ERR_UNKNOWN_INTERRUPT); F(I2C_ERR_UNEXPECTED_STATUS);
    puts("}");
}
int main(void) {
    const u32 one = 1;
    CHECK(*(const u8 *)&one == 1 && sizeof(u32) == BYTES_PER_FIFO_WORD);
    constants();
    struct tegra_i2c_dev d = {.chipdata = &tegra124_i2c_chipdata, .ack = -1};
    unsigned pair, reg, len;
    CHECK(scanf("%u%u%u", &pair, &reg, &len) == 3 && pair <= 1 && reg <= 255 && len && len <= 8);
    d.length = len;
    memset(d.frame, 0xab, sizeof(d.frame));
    memset(d.frame + 1, 0xcc, len);
    u8 pointer = reg;
    struct i2c_msg wr = {0x58, 0, 1, &pointer}, rd = {0x58, I2C_M_RD, len, d.frame + 1};
    CHECK(!queue(&d, pair ? &wr : &rd, pair ? MSG_END_REPEAT_START : MSG_END_STOP,
                 pair ? &rd : NULL, MSG_END_STOP));
    CHECK(d.unmask_saw_read && d.msg_add == 0x58 && d.msg_err == I2C_ERR_NONE && d.io_header == 0xa00b0);
    if (pair) CHECK(d.final_header_saw_write && d.msg_buf == d.next_msg_buf &&
        d.msg_buf_remaining == d.next_msg_buf_remaining && d.msg_err == d.next_msg_err &&
        d.msg_read == d.next_msg_read && d.msg_add == d.next_msg_add &&
        d.packet_header == d.next_packet_header && d.io_header == d.next_io_header &&
        d.payload_size == d.next_payload_size);
    printf("{\"tx_words\":[");
    for (unsigned i = 0; i < d.ntx; i++) printf("%s%u", i ? "," : "", d.tx[i]);
    printf("],\"remaining\":%zu,\"use_single\":%d,\"mask\":%u,\"write_current_at_final_header\":%d,"
           "\"read_current_at_unmask\":%d}\n", d.msg_buf_remaining, d.use_single_xfer_complete,
           d.mask, d.final_header_saw_write, d.unmask_saw_read);
    for (;;) {
        unsigned status, busy, added;
        int n = scanf("%u%u%u%d", &status, &busy, &added, &expected_guard);
        if (n == EOF) break;
        CHECK(n == 4 && status <= 0xffff && busy <= 1 && added <= 8 - d.tail);
        CHECK(!d.msg_complete && !guard_line && !d.status); /* No callbacks into a retired fixture. */
        for (unsigned i = 0; i < added; i++) CHECK(scanf("%u", &d.rx[d.tail++]) == 1);
        d.ack = -1; d.status = status; d.controller_status = busy ? I2C_STATUS_BUSY : 0;
        int ret = tegra_i2c_isr(0, &d); /* Inject raw sample, not an IRQ mask or polling loop. */
        CHECK(guard_line == expected_guard && ret == (guard_line ? -1 : IRQ_HANDLED));
        CHECK(d.frame[0] == 0xab && pointer == reg && d.msg_buf_remaining <= len);
        for (unsigned i = len + 1; i < sizeof(d.frame); i++) CHECK(d.frame[i] == 0xab);
        printf("{\"remaining\":%zu,\"buffer_hex\":\"", d.msg_buf_remaining);
        for (unsigned i = 1; i <= len; i++) printf("%02x", (unsigned)d.frame[i]);
        printf("\",\"cursor\":%td,\"fifo_words_left\":%u,\"ack\":%d,\"mask\":%u,"
               "\"wake_line\":%d,\"msg_err\":%d,\"guard_line\":%d,\"irq_disabled\":%d}\n",
               d.msg_buf - (d.frame + 1), d.tail - d.head, d.ack, d.mask, wake_line,
               d.msg_err, guard_line, d.irq_disabled);
    }
    CHECK(!ferror(stdin));
    return 0;
}
'''


def _check(observed, expected, name):
    if observed != expected:
        raise ValueError(f'{name}: expected {expected!r}, observed {observed!r}')


def _pinned_host():
    r57 = runpy.run_path(str(_R57))  # No import or bytecode cache in the frozen R57 directory.
    lines, source = r57['_source']()  # Offline Git rev:path, blob length and Git oid verification.
    _check((r57['REV'], source['path'], source['blob'], source['bytes'], source['sha256']),
           (_REV, _DRIVER, _BLOB, 48331, _SHA256), 'R57 source identity')
    ranges = []

    def splice(m):
        lo, hi = map(int, m.groups())
        ranges.append([lo, hi])
        return f'#line {lo} "{_DRIVER}"\n' + ''.join(lines[lo - 1:hi]) + '#line 1 "memory-fixture"'

    host = re.sub(r'^// D (\d+)-(\d+)$', splice, _HOST, flags=re.M)
    return host, {**source, 'compiled_ranges': sorted(ranges)}


def _event(status, words, rem, data, *, cursor=0, left=0, wake=0, err=0, guard=0, busy=False, disabled=0):
    # Expectations are literal observations, not a producer for the C path.
    expected = dict(remaining=rem, buffer_hex=data, cursor=cursor, fifo_words_left=left,
                    ack=-1 if guard == 799 else status, mask=0 if wake == 879 else 237,
                    wake_line=wake, msg_err=err, guard_line=guard, irq_disabled=disabled)
    return (status, words, busy, guard, expected)


def _cases():
    e, sample, old = _event, 0x776655a5, 0xdeadbe37
    drain = e(1, [sample], 0, 'a5')
    all_done = e(64, [], 0, 'a5', wake=823)
    combined = e(65, [sample], 0, 'a5', wake=823)
    clean = 'One byte drained before the ALL completion branch.'
    # name, paired, register, requested bytes, explicit IRQ/FIFO samples, interpretation
    return [
        ('split_rx_all', True, 0x28, 1, [drain, all_done], clean),
        ('coalesced_rx_all', True, 0x2b, 1, [combined], clean),
        ('packet_before_and_after_rx', True, 0x44, 1,
         [e(128, [], 1, 'cc'), drain, e(128, [], 0, 'a5'), all_done],
         'PACKET does not promote a message or wake this pair, even once no bytes remain.'),
        ('packet_with_rx_no_all', True, 0x28, 1, [e(129, [sample], 0, 'a5')],
         'Data exists, but paired waiter has not been woken.'),
        ('unchanged_byte_value', True, 0x28, 1, [e(65, [0x102030cc], 0, 'cc', wake=823)],
         'The returned byte can equal the untouched-buffer sentinel; use byte count.'),
        ('empty_fifo_then_valid', True, 0x28, 1, [e(1, [], 1, 'cc'), combined],
         'RX request with zero FIFO words copies nothing; later valid data can progress.'),
        ('stale_all_no_rx', True, 0x28, 1, [e(64, [old], 1, 'cc', left=1, guard=822)],
         'ALL does not drain available data. Outstanding byte would violate line 822.'),
        ('empty_rx_with_all', True, 0x28, 1, [e(65, [], 1, 'cc', guard=822)],
         'No word to drain on coalesced status. Guard intercepted; no completion.'),
        ('duplicate_rx_before_all', True, 0x28, 1, [drain, e(1, [old], 0, 'a5', left=1, guard=799)],
         'Stale second RX request before ALL hits the zero-remaining guard before ack or drain.'),
        ('excess_words', True, 0x28, 1, [e(65, [sample, old], 0, 'a5', left=1, wake=823)],
         'OEM wakes with one FIFO word left; this is not evidence of a clean one-word transfer.'),
        ('stale_word_without_provenance', True, 0x28, 1,
         [e(128, [old], 1, 'cc', left=1), e(65, [], 0, '37', wake=823)],
         'A synthetic old word injected after submit is indistinguishable to this ISR. '
         'Fresh empty FIFOs and status ownership are separate preconditions.'),
        ('short_multibyte', True, 0x28, 5,
         [e(1, [0x44332211], 1, '11223344cc', cursor=4), e(64, [], 1, '11223344cc', cursor=4, guard=822)],
         'Four bytes do not satisfy five; do not publish a short read.'),
        ('full_word_and_partial_tail', True, 0x28, 7,
         [e(1, [0x44332211], 3, '11223344cccccc', cursor=4),
          e(65, [0x88776655], 0, '11223344556677', cursor=4, wake=823)],
         'Only full words advance the stored cursor. The three-byte memcpy tail changes remaining to zero.'),
        ('no_ack_with_rx_all', True, 0x28, 1, [e(73, [sample], 1, 'cc', left=1, wake=879, err=1)],
         'NACK preempts both drain and normal completion.'),
        ('arbitration_lost', True, 0x28, 1, [e(4, [], 1, 'cc', wake=879, err=2)], 'Arbitration error wake.'),
        ('tx_overflow', True, 0x28, 1, [e(32, [], 1, 'cc', wake=879, err=32)], 'Overflow uses the IRQ bit in msg_err.'),
        ('combined_errors', True, 0x28, 1, [e(109, [sample], 1, 'cc', left=1, wake=879, err=35)],
         'NACK, arbitration loss and TX overflow accumulate error flags (1|2|32).'),
        ('error_after_drain', True, 0x28, 1, [drain, e(72, [], 0, 'a5', wake=879, err=1)],
         'Even an already copied byte and ALL are not success after a NACK.'),
        ('zero_status_isr', True, 0x28, 1, [e(0, [], 1, 'cc', wake=879, err=4, disabled=1)],
         'A delivered zero-status IRQ, not a poll returning no event.'),
        ('busy_tx_during_read', True, 0x28, 1, [e(2, [], 1, 'cc', wake=879, err=8, busy=True, disabled=1)],
         'BUSY in the separate controller status, TX_REQ alone, active read and bytes outstanding.'),
        ('forced_rx_underflow_bit', True, 0x28, 1, [e(16, [], 1, 'cc')],
         'Declared but not enabled in the pair mask and not a member of OEM status_err. Forced sample only.'),
        ('forced_bus_clear_done', True, 0x28, 1, [e(2048, [], 1, 'cc', wake=879)],
         'Masked recovery bit forced into Tegra124 ISR. Takes err wake without setting msg_err or draining.'),
        ('single_rx_packet', False, 0x28, 1, [e(129, [sample], 0, 'a5', wake=827)],
         'Contrast only: a standalone read enables single-packet completion.'),
        ('single_packet_short', False, 0x28, 1, [e(128, [], 1, 'cc', guard=826)],
         'Even standalone packet completion requires no bytes outstanding.'),
    ]


def measure(workdir: Path) -> dict:
    """Compile and check immutable OEM fragments against bounded memory fixtures in a temp dir."""
    host, source = _pinned_host()
    constants, cases = None, {}
    with tempfile.TemporaryDirectory(prefix='mocha-rx-', dir=workdir) as tmp:
        scratch = Path(tmp).resolve()
        src, exe = scratch / 'capture.c', scratch / 'capture'
        src.write_text(host, encoding='utf-8')
        env = dict(os.environ, TMPDIR=str(scratch), LC_ALL='C')
        subprocess.run(['cc', '-std=c11', '-O1', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
                        '-fsanitize=undefined', '-fno-sanitize-recover=undefined', src, '-o', exe],
                       check=True, cwd=scratch, env=env)
        for name, pair, reg, length, events, detail in _cases():
            inputs = [f'{int(pair)} {reg} {length}']
            for status, words, busy, guard, _ in events:
                inputs.append(' '.join(map(str, (status, int(busy), len(words), guard, *words))))
            out = subprocess.run([exe], check=True, cwd=scratch, env=env, text=True,
                                 input='\n'.join(inputs) + '\n', stdout=subprocess.PIPE)
            observed_constants, queue, *observed = map(json.loads, out.stdout.splitlines())
            if constants is None:
                constants = observed_constants
            _check(observed_constants, constants, name + '/register definitions')
            read_header = [0x10010, length - 1, 0xa00b0]
            _check(queue, dict(tx_words=([0x10010, 0, 0x100b0, reg] if pair else []) + read_header,
                               remaining=length, use_single=int(not pair), mask=237,
                               write_current_at_final_header=int(pair), read_current_at_unmask=1), name + '/queue')
            steps = []
            for (status, words, busy, _, expected), row in zip(events, observed, strict=True):
                _check(row, expected, name + '/IRQ')
                steps.append(dict(status=status, controller_status=256 if busy else 0, added_words=words, **row))
            cases[name] = dict(paired=pair, register=reg if pair else None, request_bytes=length,
                               queued=queue, events=steps, interpretation=detail)
    return {
        'revision': _REV, 'sources': [source], 'interrupts': constants,
        'promotion': {'next_header_lines': [884, 927], 'copy_lines': [710, 722], 'call_line': 1011,
                      'first_irq_unmask_line': 1022, 'pair_mask': 237,
                      'observation': 'The first write is current at the seventh TX word; the second message '
                                     'is already current before unmasking IRQs. No IRQ promotes it.'},
        'cases': cases,
        'scope': 'Host little-endian memory only, Tegra124 chipdata, synthetic tag 0 and test words. '
                 'No ARM execution, MMIO, PMIC observation, transaction generation, live IRQs, timing or ownership. '
                 'Queues start empty. OEM line 941 normally calls FIFO flush (406-422); not executed. '
                 'ISRs consume explicitly injected raw samples, including two otherwise masked bits. '
                 'An ack of -1 means no acknowledgment write. Guard/wake lines are 0 when not observed. '
                 'Wake lines 823/827 are normal; 879 is the err path, not proof of transaction success. '
                 'No wait, retry, controller recovery or errno conversion executed (1027-1163).',
    }


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as work:
        print(json.dumps(measure(Path(work)), indent=2))
