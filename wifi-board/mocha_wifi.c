/* Board wiring from MiCode mocha-kk-oss, revision 79b4898e25fe. */
#include "io.h"

static int leave_pad_dpd(wifi_delay delay)
{
    /* Tegra124 SDMMC1 = bit 1 of PMC IO_DPD2_REQ / IO_DPD2_STATUS. */
    wifi_u32 sample, timing;
    int ready;
    if (!(reg32(WIFI_PMC + 0x1c4) & BIT(1))) return WIFI_OK;
    sample = reg32(WIFI_PMC + 0x20);
    timing = reg32(WIFI_PMC + 0x1c8);
    set32(WIFI_PMC + 0x20, 1);
    set32(WIFI_PMC + 0x1c8, 64); /* At least 200 ns at a 204 MHz APB clock. */
    set32(WIFI_PMC + 0x1c0, BIT(30) | BIT(1));
    ready = wait_bits(WIFI_PMC + 0x1c4, 4, BIT(1), 0, 1000, delay);
    set32(WIFI_PMC + 0x1c8, timing);
    set32(WIFI_PMC + 0x20, sample);
    return ready ? WIFI_OK : WIFI_PAD_POWER;
}

static int set_pad(unsigned offset, unsigned low_bits)
{
    /* SFSEL, pull, tristate, receiver; preserve lock and unrelated pad controls. */
    bits32(WIFI_APB + offset, 0x3f, low_bits);
    return (reg32(WIFI_APB + offset) & 0x3f) == low_bits;
}

static int prepare_pins(void)
{
    unsigned i;
    /* X7 = bank 5 port 3, U5 = bank 5 port 0. Mask writes preserve nearby pins. */
    set32(WIFI_GPIO + 0x5ac, 0x8000); /* Set output latch low before enabling output. */
    set32(WIFI_GPIO + 0x59c, 0x8080);
    set32(WIFI_GPIO + 0x58c, 0x8080);
    set32(WIFI_GPIO + 0x590, 0x2000); /* PU5 input */
    set32(WIFI_GPIO + 0x580, 0x2020);
    if (!set_pad(0x3384, 1) || !set_pad(0x3198, 0x28)) return WIFI_PINMUX;
    if (!(reg32(WIFI_GPIO + 0x50c) & 0x80) || !(reg32(WIFI_GPIO + 0x51c) & 0x80) ||
        !(reg32(WIFI_GPIO + 0x500) & 0x20) || (reg32(WIFI_GPIO + 0x510) & 0x20))
        return WIFI_PINMUX;
    /* PY4..7 / PZ0..1 belong to the SD peripheral. */
    set32(WIFI_GPIO + 0x680, 0xf000);
    set32(WIFI_GPIO + 0x684, 0x0300);
    if ((reg32(WIFI_GPIO + 0x600) & 0xf0) || (reg32(WIFI_GPIO + 0x604) & 3))
        return WIFI_PINMUX;
    for (i = 0; i < 6; ++i)
        if (!set_pad(0x3048 + 4 * i, i ? 0x28 : 0x20)) return WIFI_PINMUX;
    /* SDIO1 drive group has no writable LP field on T124: HSM, Schmitt, PD/PU, slew. */
    bits32(WIFI_APB + 0x8ec, 0xf000000cu | (0x7fu << 12) | (0x7fu << 20),
           BIT(2) | (32u << 12) | (42u << 20));
    return WIFI_OK;
}

int mocha_wifi_prepare(wifi_delay delay)
{
    int rc;
    if (!delay) return WIFI_BAD_ARGUMENT;
    rc = leave_pad_dpd(delay);
    if (rc) return rc;
    rc = prepare_pins();
    if (rc) return rc;
    delay(100000); /* OEM WLAN_PWR off settling time. PCC5 is unused by the OEM reset callback. */
    set32(WIFI_CAR + 0x300, BIT(14)); /* RST_DEVICES_L_SET, SDMMC1 only */
    bits32(WIFI_CAR + 0x150, 0xe00000ff, 15); /* PLLP 408 MHz * 2/(15+2) = 48 MHz. */
    set32(WIFI_CAR + 0x320, BIT(14)); /* CLK_ENB_L_SET */
    delay(5);
    set32(WIFI_CAR + 0x304, BIT(14)); /* RST_DEVICES_L_CLR */
    delay(5);
    if ((reg32(WIFI_CAR + 0x10) & BIT(14)) == 0 || (reg32(WIFI_CAR + 4) & BIT(14)) ||
        (reg32(WIFI_CAR + 0x150) & 0xe00000ff) != 15) return WIFI_PARENT_CLOCK;
    wifi_write(WIFI_SD + 0x2f, 1, 1);
    if (!wait_bits(WIFI_SD + 0x2f, 1, 1, 0, 10000, delay)) return WIFI_HOST_RESET;
    /* Only normal speed (identification up to 400 kHz, operation up to 24 MHz). */
    bits32(WIFI_SD + 0x100, 0x1fff000fu, (2u << 24) | BIT(3) | BIT(0));
    wifi_write(WIFI_SD + 0x2c, 2, 0);
    wifi_write(WIFI_SD + 0x29, 1, 0x0b); /* 1.8 V selector + SDHCI bus power. */
    wifi_write(WIFI_SD + 0x3e, 2, (wifi_read(WIFI_SD + 0x3e, 2) & ~0x1007u) | BIT(3));
    bits32(WIFI_SD + 0x1e0, BIT(31) | 15, BIT(31) | 7);
    bits32(WIFI_SD + 0x1e4, 0xa0007f7fu, 0xa0007676u);
    delay(2);
    rc = wait_bits(WIFI_SD + 0x1ec, 4, BIT(31), 0, 1000, delay) ? WIFI_OK : WIFI_PAD_CALIBRATION;
    bits32(WIFI_SD + 0x1e0, BIT(31), 0);
    if (rc) return rc;
    set32(WIFI_GPIO + 0x5ac, 0x8080);
    delay(100000); /* OEM WLAN_PWR on settling time. */
    if (!(reg32(WIFI_GPIO + 0x52c) & 0x80) || (wifi_read(WIFI_SD + 0x29, 1) & 15) != 0x0b ||
        !(wifi_read(WIFI_SD + 0x3e, 2) & BIT(3))) {
        set32(WIFI_GPIO + 0x5ac, 0x8000);
        delay(100000);
        return WIFI_POWER;
    }
    wifi_write(WIFI_SD + 0x2e, 1, 14);
    set32(WIFI_SD + 0x38, 0); /* Windows enables GIC delivery after connecting its ISR. */
    set32(WIFI_SD + 0x34, 0);
    set32(WIFI_SD + 0x30, 0xffffffffu);
    return WIFI_OK;
}
