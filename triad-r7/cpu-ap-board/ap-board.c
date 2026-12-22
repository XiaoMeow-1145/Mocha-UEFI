// SPDX-License-Identifier: GPL-2.0+
/*
 * Mocha R7: mar_board() for ap-retain.c. Included last by ap-publisher.c.
 *
 * Of the code the CPU1-3 path adds to the publisher, this is the only file that
 * names a register address or issues an SMC (the one CP15 write of the build,
 * CPU0's ACTLR.SMP, is in ap-early.c, a separate object):
 *   PMC PWRGATE_TOGGLE/STATUS   0x7000e430/0x7000e438 (only these two)
 *   GICD_ITARGETSR0, GICD_SGIR  0x50041800, 0x50041f00 (Tegra124 GIC
 *                               distributor; the DT gives the same base)
 *   SMC #0                      only through mab_smc(), r0-r2 in, r0 out
 *   ACTLR on CPU0               read only, in mab_boot_smp(); the SMP bit is
 *                               set before the MMU is on, in ap-early.c
 * Values read on the board on 2026-12-12 (../2026-12-12-board-facts-1-field.json):
 * ITARGETSR0 0x01010101, NSACR 0x00060c00, ACTLR 0, CPU1-3 partitions off.
 */

#define MAB_PMC			NV_PA_PMC_BASE			/* 0x7000e400 */
#define MAB_GICD		(0x50040000u + GIC_DIST_OFFSET)	/* 0x50041000 */
#define MAB_LINE		CONFIG_SYS_CACHELINE_SIZE
#define MAB_ACTLR_SMP		BIT(6)

/*
 * mar_board() returns a constant table, so GCC may call these directly and
 * would otherwise inline them into winprobe_install_acpi(). Keeping them out
 * of line keeps every register address, the SMC and the ACTLR read in a
 * mab_* function, which build.py checks in the object and the link.
 */
#define MAB_FN			static noinline	/* linux/compiler_attributes.h */

_Static_assert(MAB_PMC == 0x7000e400, "Tegra124 PMC");
_Static_assert(MAB_GICD == 0x50041000, "Tegra124 GIC distributor");
_Static_assert(MAB_LINE == 64, "Cortex-A15 cache line");

MAB_FN u32 mab_now_ms(void *ctx)
{
	(void)ctx;
	return get_timer(0);
}

/*
 * Clean and invalidate to the point of coherency, widened to whole cache
 * lines so U-Boot does not warn. Used both before the APs read a page
 * (clean) and before CPU0 reads what an AP wrote (invalidate): CPU0 has no
 * dirty line in a parking page at that point, so the clean writes nothing
 * over an AP store, and a partial line is never discarded.
 */
static void mab_flush(const void *start, u32 len)
{
	ulong lo = (ulong)start & ~(ulong)(MAB_LINE - 1);
	ulong hi = ((ulong)start + len + MAB_LINE - 1) & ~(ulong)(MAB_LINE - 1);

	flush_dcache_range(lo, hi);
}

MAB_FN void mab_clean(void *ctx, const void *start, u32 len)
{
	(void)ctx;
	mab_flush(start, len);
}

MAB_FN void mab_invalidate(void *ctx, const void *start, u32 len)
{
	(void)ctx;
	mab_flush(start, len);
}

MAB_FN void mab_barrier(void *ctx)
{
	(void)ctx;
	dsb();
}

MAB_FN bool mab_non_secure(void *ctx)
{
	(void)ctx;
	return tegra_cpu_is_non_secure();
}

/* The stock TLK monitor saves the caller's r0-r12 and lr and writes r0 back. */
MAB_FN u32 mab_smc(void *ctx, u32 fn, u32 arg1, u32 arg2)
{
	register u32 r0 asm("r0") = fn;
	register u32 r1 asm("r1") = arg1;
	register u32 r2 asm("r2") = arg2;

	(void)ctx;
	asm volatile(".arch_extension sec\n\tsmc\t#0"
		     : "+r"(r0), "+r"(r1), "+r"(r2)
		     : : "r3", "ip", "lr", "memory", "cc");
	return r0;
}

/* Anything but the two PMC registers of the launch reads as busy and is not written. */
static bool mab_pmc_ok(u32 offset)
{
	return offset == MAL_PMC_PWRGATE_TOGGLE || offset == MAL_PMC_PWRGATE_STATUS;
}

MAB_FN u32 mab_pmc_read(void *ctx, u32 offset)
{
	(void)ctx;
	return mab_pmc_ok(offset) ? readl(MAB_PMC + offset) : ~0u;
}

MAB_FN void mab_pmc_write(void *ctx, u32 offset, u32 value)
{
	(void)ctx;
	if (mab_pmc_ok(offset))
		writel(value, MAB_PMC + offset);
}

MAB_FN u32 mab_itargetsr0(void *ctx)
{
	(void)ctx;
	return readl(MAB_GICD + GICD_ITARGETSRn);
}

MAB_FN void mab_sgir(void *ctx, u32 value)
{
	(void)ctx;
	writel(value, MAB_GICD + GICD_SGIR);
}

extern u32 mocha_ap_early[3];	/* ap-early.c: SCTLR, ACTLR, NSACR in board_init_f() */

/*
 * CPU0's ACTLR.SMP, set by mach_cpu_init() (ap-early.c) in board_init_f(),
 * before U-Boot turned on the MMU and the data cache. Only read here: the MMU
 * and caches are on now, and no SMP change is made in that state. If it is
 * clear, print what mach_cpu_init() saw, so the reason shows on the screen:
 * SCTLR.M/C set (MMU or D-cache on then), NSACR.NS_SMP clear, or neither
 * (the write did not take effect).
 */
MAB_FN bool mab_boot_smp(void)
{
	u32 actlr;

	asm volatile("mrc p15, 0, %0, c1, c0, 1" : "=r"(actlr));
	if (actlr & MAB_ACTLR_SMP)
		return true;
	printf("WINPROBE board_init_f SCTLR=%08x ACTLR=%08x NSACR=%08x\n",
	       mocha_ap_early[0], mocha_ap_early[1], mocha_ap_early[2]);
	return false;
}

static const struct mal_platform mab_launch_platform = {
	.now_ms = mab_now_ms,
	.clean = mab_clean,
	.barrier = mab_barrier,
	.non_secure = mab_non_secure,
	.smc = mab_smc,
	.pmc_read = mab_pmc_read,
	.pmc_write = mab_pmc_write,
};

static const struct mwg_platform mab_gate_platform = {
	.now_ms = mab_now_ms,
	.invalidate = mab_invalidate,
	.barrier = mab_barrier,
	.read_itargetsr0 = mab_itargetsr0,
	.write_sgir = mab_sgir,
};

static const struct mar_board mab_board = {
	.launch = &mab_launch_platform,
	.gate = &mab_gate_platform,
	.resident = { mab_resident, sizeof(mab_resident), MAB_RESIDENT_WAIT },
	.entry = { mab_entry, sizeof(mab_entry), MAB_ENTRY_PAGES },
	.boot_smp = mab_boot_smp,
};

static const struct mar_board *mar_board(void)
{
	return &mab_board;
}
