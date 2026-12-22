// SPDX-License-Identifier: GPL-2.0+
/*
 * Mocha R7 board facts for the CPU1-3 launch design. READ ONLY.
 *
 * Freestanding: no calls, no external symbols, no store except to out[].
 * Every memory access is one 32-bit load of a register that the stock
 * non-secure Linux 3.10 kernel or this U-Boot already accesses on Tegra124;
 * every CP15 access is an MRC that ARMv7 permits at non-secure PL1. Not read
 * on purpose: GICC_IAR (acknowledges an interrupt), EVP and SB (may be
 * secure only), IRAM. No SMC, no barrier, no cache or power operation.
 */

typedef unsigned int mbf_u32;

#define MBF_FACTS 27

static inline mbf_u32 mbf_read(mbf_u32 address)
{
	return *(volatile const mbf_u32 *)address;
}

#define MBF_MRC(op1, crn, crm, op2)						\
	({ mbf_u32 v_;								\
	   __asm__ volatile("mrc p15, " #op1 ", %0, " #crn ", " #crm ", " #op2 \
			    : "=r"(v_));					\
	   v_; })

void mocha_board_facts(mbf_u32 out[MBF_FACTS])
{
	mbf_u32 cpsr;

	__asm__ volatile("mrs %0, cpsr" : "=r"(cpsr));
	out[0] = cpsr;
	out[1] = MBF_MRC(0, c0, c0, 0);		/* MIDR */
	out[2] = MBF_MRC(0, c0, c0, 5);		/* MPIDR */
	out[3] = MBF_MRC(0, c1, c0, 0);		/* SCTLR */
	out[4] = MBF_MRC(0, c1, c0, 1);		/* ACTLR: SMP bit 6 */
	out[5] = MBF_MRC(0, c1, c1, 2);		/* NSACR: NS_SMP bit 18 */

	out[6] = mbf_read(0x70000804);		/* APB_MISC HIDREV */
	out[7] = mbf_read(0x70019070);		/* MC_SECURITY_CFG0 (U-Boot NS test) */
	out[8] = mbf_read(0x7000e430);		/* PMC PWRGATE_TOGGLE: START bit 8 */
	out[9] = mbf_read(0x7000e438);		/* PMC PWRGATE_STATUS: CPU1-3 = 9-11 */
	out[10] = mbf_read(0x6000702c);		/* FLOW cluster control */
	out[11] = mbf_read(0x60007014);		/* FLOW HALT_CPU1_EVENTS */
	out[12] = mbf_read(0x60007018);		/* FLOW CPU1_CSR */
	out[13] = mbf_read(0x6000701c);		/* FLOW HALT_CPU2_EVENTS */
	out[14] = mbf_read(0x60007020);		/* FLOW CPU2_CSR */
	out[15] = mbf_read(0x60007024);		/* FLOW HALT_CPU3_EVENTS */
	out[16] = mbf_read(0x60007028);		/* FLOW CPU3_CSR */

	out[17] = mbf_read(0x50041000);		/* GICD_CTLR (this view) */
	out[18] = mbf_read(0x50041004);		/* GICD_TYPER */
	out[19] = mbf_read(0x50041008);		/* GICD_IIDR */
	out[20] = mbf_read(0x50041100);		/* GICD_ISENABLER0 (banked) */
	out[21] = mbf_read(0x50041800);		/* GICD_ITARGETSR0 (banked) */
	out[22] = mbf_read(0x50042000);		/* GICC_CTLR (this view) */
	out[23] = mbf_read(0x50042004);		/* GICC_PMR */
	out[24] = mbf_read(0x50042008);		/* GICC_BPR */
	out[25] = mbf_read(0x50042018);		/* GICC_HPPIR: no acknowledge */
	out[26] = mbf_read(0x500420fc);		/* GICC_IIDR */
}
