#ifndef MOCHA_WIFI_IO_H
#define MOCHA_WIFI_IO_H
#include "mocha_wifi.h"
#define WIFI_SD 0x700b0000u
#define WIFI_GPIO 0x6000d000u
#define WIFI_PMC 0x7000e400u
#define WIFI_CAR 0x60006000u
#define WIFI_APB 0x70000000u
#define BIT(n) (1u << (n))
#ifdef MOCHA_WIFI_MODEL
wifi_u32 wifi_read(wifi_u32 address, unsigned width);
void wifi_write(wifi_u32 address, unsigned width, wifi_u32 value);
#else
static inline wifi_u32 wifi_read(wifi_u32 address, unsigned width)
{
    __UINTPTR_TYPE__ a = address;
    wifi_u32 v;
    if (width == 1) v = *(volatile wifi_u8 *)a;
    else if (width == 2) v = *(volatile wifi_u16 *)a;
    else v = *(volatile wifi_u32 *)a;
    __asm__ volatile ("dmb sy" ::: "memory");
    return v;
}
static inline void wifi_write(wifi_u32 address, unsigned width, wifi_u32 value)
{
    __UINTPTR_TYPE__ a = address;
    __asm__ volatile ("dmb sy" ::: "memory");
    if (width == 1) *(volatile wifi_u8 *)a = (wifi_u8)value;
    else if (width == 2) *(volatile wifi_u16 *)a = (wifi_u16)value;
    else *(volatile wifi_u32 *)a = value;
    __asm__ volatile ("dsb sy" ::: "memory");
}
#endif
static inline wifi_u32 reg32(wifi_u32 a) { return wifi_read(a, 4); }
static inline void set32(wifi_u32 a, wifi_u32 v) { wifi_write(a, 4, v); }
static inline void bits32(wifi_u32 a, wifi_u32 mask, wifi_u32 value)
{
    set32(a, (reg32(a) & ~mask) | (value & mask));
}
static inline int wait_bits(wifi_u32 a, unsigned width, wifi_u32 mask,
                            wifi_u32 value, unsigned polls, wifi_delay delay)
{
    while (polls--) {
        if ((wifi_read(a, width) & mask) == value) return 1;
        delay(10);
    }
    return 0;
}
#endif
