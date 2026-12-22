// SPDX-License-Identifier: GPL-2.0+
/*
 * Mocha R7, CPU1-3 build only: set CPU0's ACTLR.SMP while the MMU and the data
 * cache are still off. A separate object of the same build as ap-publisher.c.
 *
 * The stock loader enters U-Boot the way it enters the stock Linux kernel,
 * whose boot protocol requires the MMU and data cache off. This U-Boot has
 * CONFIG_SKIP_LOWLEVEL_INIT=y and turns them on only in board_init_r() ->
 * initr_caches() -> enable_caches() -> dcache_enable(). board_init_f() calls
 * mach_cpu_init() before that; this file replaces the weak, empty default in
 * common/board_f.c. U-Boot's comment on v7_enable_smp() (asm/armv7.h) places
 * SMP changes "during boot before MMU has been enabled".
 *
 * The bit is written only if, read here:
 *   SCTLR.M and SCTLR.C are clear (if not, the entry state is not what the
 *   paragraph above assumes, and nothing is written);
 *   ACTLR.SMP is clear;
 *   NSACR.NS_SMP is set (non-secure, an ACTLR write traps without it, and with
 *   it only the SMP bit takes effect).
 * Cortex-A15 erratum 799270 as U-Boot's v7_enable_smp() handles it: a device
 * register is read just before the write and its (zeroed) value folded in.
 * dsb()/isb() rather than that helper's CP15 barrier operations.
 *
 * Nothing is printed (no console yet). The three values read are kept in
 * mocha_ap_early[], placed in .data so that this write before relocation is
 * copied with the image, as from_spl is in arch/arm/mach-tegra/board.c (written
 * even earlier, in save_boot_params()). mab_boot_smp() in ap-board.c reads the
 * bit back before any AP is started; if it is clear, it prints them and leaves
 * CPU0 only. ~0 in all three means mach_cpu_init() did not run.
 * Always returns 0: board_init_f() hangs on a non-zero initcall.
 */
#if !defined(CONFIG_MOCHA_R7) || CONFIG_MOCHA_R7 != 1
#error "This entry is for the R7 build."
#endif
#if !defined(CONFIG_MOCHA_AP_OWNER) || CONFIG_MOCHA_AP_OWNER != 1
#error "The CPU0 SMP setup belongs to the CPU1-3 build: -DCONFIG_MOCHA_AP_OWNER=1."
#endif
#ifndef CONFIG_TARGET_MOCHA
#error "The CPU1-3 build is for the Mocha board only."
#endif

#include <init.h>
#include <asm/io.h>
#include <asm/arch/tegra.h>
#include <linux/bitops.h>

#define MAE_SCTLR_M		BIT(0)
#define MAE_SCTLR_C		BIT(2)
#define MAE_ACTLR_SMP		BIT(6)
#define MAE_NSACR_NS_SMP	BIT(18)
#define MAE_PWRGATE_STATUS	(NV_PA_PMC_BASE + 0x38)

_Static_assert(MAE_PWRGATE_STATUS == 0x7000e438, "Tegra124 PMC PWRGATE_STATUS");

extern u32 mocha_ap_early[3];
u32 mocha_ap_early[3] __section(".data") = { ~0u, ~0u, ~0u };	/* SCTLR, ACTLR, NSACR */

int mach_cpu_init(void)
{
	u32 sctlr, actlr, nsacr;

	asm volatile("mrc p15, 0, %0, c1, c0, 0" : "=r"(sctlr));
	asm volatile("mrc p15, 0, %0, c1, c0, 1" : "=r"(actlr));
	asm volatile("mrc p15, 0, %0, c1, c1, 2" : "=r"(nsacr));
	mocha_ap_early[0] = sctlr;
	mocha_ap_early[1] = actlr;
	mocha_ap_early[2] = nsacr;
	if (sctlr & (MAE_SCTLR_M | MAE_SCTLR_C) || actlr & MAE_ACTLR_SMP ||
	    !(nsacr & MAE_NSACR_NS_SMP))
		return 0;
	actlr |= MAE_ACTLR_SMP | (readl(MAE_PWRGATE_STATUS) & 0);
	asm volatile("mcr p15, 0, %0, c1, c0, 1" : : "r"(actlr) : "memory");
	dsb();
	isb();
	return 0;
}
