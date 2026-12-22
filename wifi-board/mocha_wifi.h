/* U-Boot / early firmware ABI, fixed-width data on both EFI ARM32 and test hosts. */
#ifndef MOCHA_WIFI_H
#define MOCHA_WIFI_H
typedef __UINT32_TYPE__ wifi_u32;
typedef __UINT16_TYPE__ wifi_u16;
typedef __UINT8_TYPE__ wifi_u8;
typedef void (*wifi_delay)(unsigned long microseconds);

enum wifi_status {
    WIFI_OK, WIFI_BAD_ARGUMENT, WIFI_PAD_POWER, WIFI_PINMUX, WIFI_PARENT_CLOCK,
    WIFI_HOST_RESET, WIFI_PAD_CALIBRATION, WIFI_POWER, WIFI_CLOCK, WIFI_TIMEOUT,
    WIFI_COMMAND_ERROR, WIFI_NO_IO_CARD, WIFI_CIS_ERROR, WIFI_R5_ERROR,
    WIFI_UNSUPPORTED_PROBE, WIFI_DATA_MISMATCH
};

struct mocha_wifi_probe_result {
    wifi_u32 step, last_command, last_argument, interrupt_status, response, ocr;
    wifi_u32 common_cis, fn1_cis, fn2_cis;
    wifi_u16 manufacturer, product, fn1_manufacturer, fn1_product, fn2_manufacturer, fn2_product;
    wifi_u8 functions, cccr, io_ready, cmd52_value, cmd53_value, wow_level;
    wifi_u8 irq_enable, irq_pending, wow_seen_high, dat1_irq_seen;
    wifi_u32 present_state;
    int probe_status, restore_status;
};

/* Invoke before ExitBootServices, after LK board power and before installing SDC1. */
int mocha_wifi_prepare(wifi_delay delay_us);
/* Exclusive, pre-OS diagnostic. Always reinitializes the chip for Windows on exit. */
int mocha_wifi_probe(wifi_delay delay_us, struct mocha_wifi_probe_result *result);
#endif
