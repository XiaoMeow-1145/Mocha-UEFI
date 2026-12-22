// SPDX-License-Identifier: GPL-2.0+
/*
 * Mocha: raise the CPU PLL from the boot setting (12 MHz * 116 / 2 = 696 MHz)
 * to 12 MHz * 170 / 2 = 1020 MHz, at the supply voltage the board starts with.
 *
 * Nothing is written unless everything read first is exactly what the board
 * showed on 2026-12-21 (../cpu-volt-probe): oscillator 12 MHz, PLLX enabled and
 * locked with M 1, N 116, P 1 and not in IDDQ, the CPU on PLLX undivided,
 * PLLP enabled at 408 MHz, and both CPU-supply selectors at 1.00 V or more.
 *
 * Order, as tegra12_pllxc_clk_set_rate() and tegra12_super_clk_set_parent() in
 * the Android kernel do it without the dynamic ramp: run source to PLLP, PLLX
 * enable off, new N, enable on, wait for lock, run source back to PLLX. If the
 * new setting does not lock the old one is put back the same way. If that does
 * not lock either the CPU stays on PLLP.
 */
#include <config.h>
#include <dm.h>
#include <efi_loader.h>
#include <stdio.h>
#include <video.h>
#include <asm/io.h>
#include <asm/arch/clock.h>
#include <linux/delay.h>
#include <power/pmic.h>

#define CAR			0x60006000UL
#define OSC_CTRL		(CAR + 0x050)
#define PLLP_BASE		(CAR + 0x0a0)
#define PLLX_BASE		(CAR + 0x0e0)
#define CCLKG_BURST		(CAR + 0x368)
#define CCLKG_DIVIDER		(CAR + 0x36c)
#define PLLX_MISC3		(CAR + 0x518)

#define PLL_BYPASS		BIT(31)
#define PLL_ENABLE		BIT(30)
#define PLL_LOCK		BIT(27)
#define PLLX_IDDQ		BIT(3)
#define PLLX_N_MASK		(0xffU << 8)
#define PLLX_BOOT		0x40107401U	/* enable, P 1, N 116, M 1 */
#define N_BOOT			116U
#define N_NEW			170U
#define BURST_ON_PLLX		0x20008888U
#define BURST_ON_PLLP		0x20008848U	/* run source 4, the rest as found */
#define DIVIDER_NONE		0x80000000U
#define PLLP_HZ			408000000U
#define VSEL_1V00		56U		/* 0.5 V + (56 - 6) * 10 mV */
#define LOCK_POLLS		200
#define LOCK_POLL_US		10
#define FAIL_HOLD_SECONDS	8

int __real_efi_watchdog_register(void);

/* 0 not run, 1 at 1020 MHz, 2 start state not as expected (nothing written),
 * 3 new setting did not lock, old one restored, 4 neither locked, CPU left on PLLP */
u32 mocha_cpufreq_state;
u32 mocha_cpufreq_why;		/* for state 2: which check, 1..9 */
u32 mocha_cpufreq_base;		/* PLLX_BASE at the end */

static bool relock(u32 n)
{
	u32 base = readl((void *)PLLX_BASE);
	int i;

	base &= ~PLL_ENABLE;
	writel(base, (void *)PLLX_BASE);
	udelay(2);
	base = (base & ~PLLX_N_MASK) | (n << 8);
	writel(base, (void *)PLLX_BASE);
	udelay(2);
	writel(base | PLL_ENABLE, (void *)PLLX_BASE);
	for (i = 0; i < LOCK_POLLS; i++) {
		udelay(LOCK_POLL_US);
		if (readl((void *)PLLX_BASE) & PLL_LOCK) {
			udelay(50);
			return true;
		}
	}
	return false;
}

static u32 start_state(void)
{
	struct udevice *pmic = NULL;
	u32 base = readl((void *)PLLX_BASE);
	u32 pllp = readl((void *)PLLP_BASE);
	int force, volt;

	if (readl((void *)OSC_CTRL) >> 28 != 8)
		return 1;
	if ((base & ~PLL_LOCK) != PLLX_BOOT || !(base & PLL_LOCK))
		return 2;
	if (readl((void *)PLLX_MISC3) & PLLX_IDDQ)
		return 3;
	if (readl((void *)CCLKG_BURST) != BURST_ON_PLLX)
		return 4;
	if (readl((void *)CCLKG_DIVIDER) != DIVIDER_NONE)
		return 5;
	if (!(pllp & PLL_ENABLE) || (pllp & PLL_BYPASS))
		return 6;
	if (clock_get_rate(CLOCK_ID_PERIPH) != PLLP_HZ)
		return 7;
	if (uclass_get_device_by_name(UCLASS_PMIC, "tps65913@58", &pmic))
		return 8;
	force = pmic_reg_read(pmic, 0x22);
	volt = pmic_reg_read(pmic, 0x23);
	if (force < 0 || volt < 0 || (volt & 0x80) || (volt & 0x7f) < VSEL_1V00 || (force & 0x7f) < VSEL_1V00)
		return 9;
	return 0;
}

noinline void mocha_cpufreq(void)
{
	char buf[96];
	int i;

	mocha_cpufreq_why = start_state();
	if (mocha_cpufreq_why) {
		mocha_cpufreq_state = 2;
	} else {
		writel(BURST_ON_PLLP, (void *)CCLKG_BURST);
		udelay(2);
		if (relock(N_NEW))
			mocha_cpufreq_state = 1;
		else
			mocha_cpufreq_state = relock(N_BOOT) ? 3 : 4;
		if (mocha_cpufreq_state != 4) {
			writel(BURST_ON_PLLX, (void *)CCLKG_BURST);
			udelay(2);
		}
	}
	mocha_cpufreq_base = readl((void *)PLLX_BASE);
	snprintf(buf, sizeof(buf), "MCF state=%u why=%u base=%08x burst=%08x\n", mocha_cpufreq_state,
		 mocha_cpufreq_why, mocha_cpufreq_base, readl((void *)CCLKG_BURST));
	puts(buf);
	video_sync_all();
	if (mocha_cpufreq_state != 1)
		for (i = 0; i < FAIL_HOLD_SECONDS; i++)
			udelay(1000000);
}

int __wrap_efi_watchdog_register(void)
{
	int ret = __real_efi_watchdog_register();

	mocha_cpufreq();
	return ret;
}
