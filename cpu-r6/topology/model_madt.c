/* SPDX-License-Identifier: GPL-2.0-or-later */
/* Offline R6 table composer. These are completed QEMU *test* records, not an
 * at-boot proof that a physical AP is still parked. Not linked into U-Boot. */
#include <stdint.h>

enum { BASE = 144, GICC = 76, GICD = 24, HEAD = 44, EXPANDED = BASE + 3 * GICC };
struct sample {
    uint32_t aff, iface, target, mpidr, midr, cpsr, sctlr, gicc_ctl;
    uint32_t tries, sgis, intack, ack_lo, ack_hi, retained, marker;
    uint32_t page, fw_entry, mock_entry;
};
struct config { uint32_t in_size, out_cap, count, pmu[4]; };

static uint32_t get(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void put(uint8_t *p, uint32_t v) {
    for (unsigned i = 0; i < 4; ++i) { p[i] = (uint8_t)v; v >>= 8; }
}
static void copy(uint8_t *d, const uint8_t *s, unsigned n) {
    for (unsigned i = 0; i < n; ++i) d[i] = s[i];
}
static uint8_t sum(const uint8_t *p, unsigned n) {
    uint8_t s = 0; while (n--) s += *p++; return s;
}
static int base_ok(const uint8_t *p) {
    const uint8_t *g = p + HEAD, *d = g + GICC;
    return get(p) == 0x43495041u && get(p+4) == BASE && p[8] == 3 && !sum(p, BASE) &&
        g[0] == 11 && g[1] == GICC && !get(g+4) && !get(g+8) && get(g+12) == 1 &&
        get(g+16) == 1 && get(g+20) == 176 && get(g+24) && !(get(g+24) & 4095) && !get(g+28) &&
        get(g+32) == 0x50042000 && !get(g+36) && !get(g+68) && !get(g+72) &&
        d[0] == 12 && d[1] == GICD && get(d+8) == 0x50041000 && !get(d+12) && d[20] == 2;
}
static int witness_ok(const struct sample *a, unsigned id, uint32_t bsp_page) {
    return a->aff == id && a->iface > 0 && a->iface < 4 && a->target == (1u << a->iface) &&
        (a->mpidr & 0xc0ffffffu) == (0x80000000u | id) && (a->midr & 0xff00fff0u) == 0x4100c0f0u &&
        (a->cpsr & 0x3ff) == 0x1d3 && !(a->sctlr & 0x1005) && (a->gicc_ctl & 1) &&
        a->tries == 4 && a->sgis == 4 && a->intack == 7 && !a->ack_lo && !a->ack_hi &&
        a->retained == a->iface && a->marker == 0x4b4f534fu && a->page && !(a->page & 4095) &&
        a->page != bsp_page && a->fw_entry == a->page + 2048 && a->mock_entry && !(a->mock_entry & 3);
}
/* Inputs and output are separate buffers. 0: invalid baseline, no bytes written.
 * 144: preserve R6 byte-for-byte, no SSDT. 372: pair with the model-only SSDT. */
unsigned mocha_model_madt(uint8_t *out, const uint8_t *base, const struct sample *ap, const struct config *cfg) {
    if (!out || !base || !cfg || cfg->in_size != BASE || cfg->out_cap < BASE || !base_ok(base)) return 0;
    int expand = ap && cfg->count == 3 && cfg->out_cap >= EXPANDED;
    uint32_t bsp_page = get(base + HEAD + 24);
    if (expand) for (unsigned i = 0; i < 4; ++i) if (cfg->pmu[i] != 176+i) expand = 0;
    if (expand) for (unsigned i = 0; i < 3; ++i) {
        if (!witness_ok(ap+i, i+1, bsp_page) || (ap[i].mock_entry & ~4095u) == bsp_page) { expand = 0; break; }
        for (unsigned j = 0; j < 3; ++j) {
            if ((i != j && (ap[i].page == ap[j].page || ap[i].iface == ap[j].iface)) ||
                (ap[i].mock_entry & ~4095u) == ap[j].page) expand = 0;
        }
    }
    if (!expand) { copy(out, base, BASE); return BASE; }
    copy(out, base, HEAD+GICC);
    for (unsigned i = 0; i < 3; ++i) {
        uint8_t *g = out + HEAD + (i+1)*GICC;
        copy(g, base+HEAD, GICC);
        put(g+4, ap[i].iface); put(g+8, ap[i].aff); put(g+20, cfg->pmu[i+1]);
        put(g+24, ap[i].page); put(g+68, ap[i].mpidr & 0x00ffffffu);
    }
    copy(out+HEAD+4*GICC, base+HEAD+GICC, GICD);
    put(out+4, EXPANDED); out[9] = 0; out[9] = (uint8_t)(0u-sum(out, EXPANDED));
    return EXPANDED;
}
