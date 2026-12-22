/* Exclusive pre-OS SDIO bus diagnostic. The card supplies every identity and data byte. */
#include "io.h"

#define STATUS (WIFI_SD + 0x30)
#define INHIBIT (WIFI_SD + 0x24)
#define CARD_IRQ BIT(8)
#define TRANSFER_EVENTS 0x23ff8033u
#define R5_ERRORS 0xcb00u

static int wait_event(wifi_delay delay, struct mocha_wifi_probe_result *r, wifi_u32 wanted)
{
    unsigned i;
    for (i = 0; i < 20000; ++i) {
        wifi_u32 status = reg32(STATUS);
        r->interrupt_status = status;
        if (status & (0x23ff0000u | BIT(15))) return WIFI_COMMAND_ERROR;
        if (status & wanted) {
            set32(STATUS, wanted);
            return WIFI_OK;
        }
        delay(10);
    }
    return WIFI_TIMEOUT;
}

static int command(wifi_delay delay, struct mocha_wifi_probe_result *r,
                   unsigned index, wifi_u32 arg, unsigned flags, unsigned mode)
{
    wifi_u32 inhibit = 1;
    int rc;
    r->last_command = index;
    r->last_argument = arg;
    r->response = 0;
    if ((flags & 3) == 3 || (flags & 0x20)) inhibit |= 2;
    if (!wait_bits(INHIBIT, 4, inhibit, 0, 20000, delay)) return WIFI_TIMEOUT;
    set32(STATUS, TRANSFER_EVENTS);
    set32(WIFI_SD + 8, arg);
    set32(WIFI_SD + 0xc, ((index << 8 | flags) << 16) | mode);
    rc = wait_event(delay, r, 1);
    if (rc) return rc;
    if (flags & 3) r->response = reg32(WIFI_SD + 0x10);
    if ((index == 52 || index == 53) && (r->response & R5_ERRORS)) return WIFI_R5_ERROR;
    if ((flags & 3) == 3) return wait_event(delay, r, 2);
    return WIFI_OK;
}

static int direct(wifi_delay d, struct mocha_wifi_probe_result *r, unsigned fn,
                  wifi_u32 addr, int write, wifi_u8 *value)
{
    wifi_u32 arg = (fn << 28) | (addr << 9);
    int rc;
    if (addr > 0x1ffff || fn > 7) return WIFI_CIS_ERROR;
    if (write) arg |= BIT(31) | *value;
    rc = command(d, r, 52, arg, 0x1a, 0);
    if (!rc && !write) *value = (wifi_u8)r->response;
    return rc;
}

static int cis(wifi_delay d, struct mocha_wifi_probe_result *r, unsigned fn,
               wifi_u32 *start, wifi_u16 *vendor, wifi_u16 *product)
{
    wifi_u32 addr = 0, end;
    wifi_u8 b = 0, link, id[4];
    unsigned i;
    int rc;
    for (i = 0; i < 3; ++i) {
        rc = direct(d, r, 0, fn * 0x100 + 9 + i, 0, &b);
        if (rc) return rc;
        addr |= (wifi_u32)b << (i * 8);
    }
    *start = addr;
    if (fn && !addr) return WIFI_OK; /* No per-function tuples; the common MANFID applies. */
    if (!addr || addr > 0x1ffff) return WIFI_CIS_ERROR;
    end = addr + 4096;
    if (end > 0x20000) end = 0x20000;
    while (addr < end) {
        rc = direct(d, r, 0, addr++, 0, &b);
        if (rc) return rc;
        if (b == 0xff) return (fn || *vendor) ? WIFI_OK : WIFI_CIS_ERROR;
        if (!b) continue;
        if (addr >= end) return WIFI_CIS_ERROR;
        rc = direct(d, r, 0, addr++, 0, &link);
        if (rc) return rc;
        if (link == 0xff) return (fn || *vendor) ? WIFI_OK : WIFI_CIS_ERROR;
        if (addr + link > end) return WIFI_CIS_ERROR;
        if (b == 0x20) { /* CISTPL_MANFID is little-endian vendor then product. */
            if (link < 4) return WIFI_CIS_ERROR;
            for (i = 0; i < 4; ++i) {
                rc = direct(d, r, 0, addr + i, 0, &id[i]);
                if (rc) return rc;
            }
            *vendor = (wifi_u16)(id[0] | id[1] << 8);
            *product = (wifi_u16)(id[2] | id[3] << 8);
            if (!*vendor || *vendor == 0xffff) return WIFI_CIS_ERROR;
            return WIFI_OK;
        }
        addr += link;
    }
    return WIFI_CIS_ERROR;
}

static int identify(wifi_delay d, struct mocha_wifi_probe_result *r)
{
    wifi_u32 window, rca;
    unsigned i;
    int rc;
    set32(WIFI_SD + 0x34, TRANSFER_EVENTS | CARD_IRQ); /* Poll status. Signal enables remain clear. */
    wifi_write(WIFI_SD + 0x2c, 2, 0x3c01); /* 48 MHz / 120 = 400 kHz */
    if (!wait_bits(WIFI_SD + 0x2c, 2, 2, 2, 10000, d)) return WIFI_CLOCK;
    wifi_write(WIFI_SD + 0x2c, 2, 0x3c05);
    d(1000); /* At least 74 identification clocks after power stabilization. */
    rc = command(d, r, 0, 0, 0, 0);
    if (rc) return rc;
    rc = command(d, r, 5, 0, 2, 0);
    if (rc) return rc;
    r->ocr = r->response;
    r->functions = (wifi_u8)((r->ocr >> 28) & 7);
    window = r->ocr & 0xffff80u; /* Fixed module VDD; VDDIO stays at 1.8 V. No S18R/CMD11. */
    if (!r->functions || !window) return WIFI_NO_IO_CARD;
    for (i = 0; i < 1000; ++i) {
        rc = command(d, r, 5, window, 2, 0);
        if (rc) return rc;
        r->ocr = r->response;
        if (r->ocr & BIT(31)) break;
        d(1000);
    }
    if (!(r->ocr & BIT(31))) return WIFI_TIMEOUT;
    rc = command(d, r, 3, 0, 0x1a, 0);
    if (rc) return rc;
    rca = r->response & 0xffff0000u;
    if (!rca || (r->response & 0xe000)) return WIFI_COMMAND_ERROR;
    rc = command(d, r, 7, rca, 0x1b, 0);
    if (rc) return rc;
    return (r->response & 0xfdffe008u) ? WIFI_COMMAND_ERROR : WIFI_OK;
}

static int inspect_card(wifi_delay d, struct mocha_wifi_probe_result *r)
{
    wifi_u8 value = 0, old_ien;
    unsigned i;
    int rc;
    r->step = 1;
    rc = identify(d, r);
    if (rc) return rc;
    r->step = 2;
    rc = direct(d, r, 0, 0, 0, &r->cccr);
    if (rc) return rc;
    rc = cis(d, r, 0, &r->common_cis, &r->manufacturer, &r->product);
    if (rc) return rc;
    rc = cis(d, r, 1, &r->fn1_cis, &r->fn1_manufacturer, &r->fn1_product);
    if (rc) return rc;
    if (r->functions >= 2) {
        rc = cis(d, r, 2, &r->fn2_cis, &r->fn2_manufacturer, &r->fn2_product);
        if (rc) return rc;
    }
    if ((r->fn1_manufacturer ? r->fn1_manufacturer : r->manufacturer) != 0x02d0)
        return WIFI_UNSUPPORTED_PROBE; /* The next read is a Broadcom-specific function register. */
    r->step = 3;
    rc = direct(d, r, 0, 2, 0, &value);
    if (rc) return rc;
    value |= 2; /* IOEx: enable F1 without touching F2 or downloading WLAN firmware. */
    rc = direct(d, r, 0, 2, 1, &value);
    if (rc) return rc;
    for (i = 0; i < 1000; ++i) {
        rc = direct(d, r, 0, 3, 0, &r->io_ready);
        if (rc) return rc;
        if (r->io_ready & 2) break;
        d(1000);
    }
    if (!(r->io_ready & 2)) return WIFI_TIMEOUT;
    r->step = 4;
    rc = direct(d, r, 1, 0x1000a, 0, &r->cmd52_value); /* Broadcom SBADDRLOW */
    if (rc) return rc;
    set32(WIFI_SD + 4, 0x10001); /* one byte, one hardware block */
    rc = command(d, r, 53, BIT(28) | (0x1000au << 9) | 1, 0x3a, 0x10);
    if (rc) return rc;
    rc = wait_event(d, r, 0x20);
    if (rc) return rc;
    r->cmd53_value = (wifi_u8)reg32(WIFI_SD + 0x20);
    rc = wait_event(d, r, 2);
    if (rc) return rc;
    if (r->cmd52_value != r->cmd53_value) return WIFI_DATA_MISMATCH;
    r->step = 5;
    rc = direct(d, r, 0, 4, 0, &old_ien);
    if (rc) return rc;
    value = old_ien | 3; /* Master + F1; firmware restore below power-cycles the chip. */
    rc = direct(d, r, 0, 4, 1, &value);
    if (rc) return rc;
    rc = direct(d, r, 0, 4, 0, &r->irq_enable);
    if (rc) return rc;
    if ((r->irq_enable & 3) != 3) return WIFI_R5_ERROR;
    for (i = 0; i < 25; ++i) {
        rc = direct(d, r, 0, 5, 0, &value); /* CCCR INTx: function interrupt pending, read-only. */
        if (rc) return rc;
        r->irq_pending |= value;
        r->dat1_irq_seen |= !!(reg32(STATUS) & CARD_IRQ);
        r->wow_level = !!(reg32(WIFI_GPIO + 0x530) & BIT(5));
        r->wow_seen_high |= r->wow_level;
        r->present_state = reg32(INHIBIT);
        d(1000);
    }
    rc = direct(d, r, 0, 4, 1, &old_ien);
    if (!rc) r->step = 6;
    return rc;
}

int mocha_wifi_probe(wifi_delay delay, struct mocha_wifi_probe_result *r)
{
    unsigned i;
    int rc;
    if (!delay || !r) return WIFI_BAD_ARGUMENT;
    for (i = 0; i < sizeof(*r); ++i) ((wifi_u8 *)r)[i] = 0;
    rc = mocha_wifi_prepare(delay);
    if (!rc) rc = inspect_card(delay, r);
    r->probe_status = rc;
    r->restore_status = mocha_wifi_prepare(delay);
    return rc ? rc : r->restore_status;
}
