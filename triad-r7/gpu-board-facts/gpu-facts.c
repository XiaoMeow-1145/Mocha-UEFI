// SPDX-License-Identifier: GPL-2.0+
/*
 * Mocha R7 GPU facts before Windows. READ ONLY.
 *
 * Freestanding: no calls, no external symbols, no store except to out[].
 * Six 32-bit loads of always-on PMC, CAR and MC registers. The stock
 * non-secure Tegra124 Linux 3.10 kernel accesses every one of them for the
 * GPU partition or its clocks (file and line in README.md).
 *
 * Not read on purpose:
 *  - the GK20A aperture (0x57000000): the partition may be unpowered,
 *    clamped or held in reset, and nothing here shows that a load is safe;
 *  - the MC video protect registers: this U-Boot touches them only when it
 *    runs secure (it runs non-secure here), and no read of them was found in
 *    the local stock sources;
 *  - PMC PWRGATE_STATUS: the stock T12x code decides GPU power from the
 *    vdd_gpu rail, not from this register, and never toggles the GPU
 *    partition through the PMC.
 * No barrier, no cache, clock, reset or power operation.
 */

typedef unsigned int mgf_u32;

#define MGF_FACTS 6

static inline mgf_u32 mgf_read(mgf_u32 address)
{
	return *(volatile const mgf_u32 *)address;
}

void mocha_gpu_facts(mgf_u32 out[MGF_FACTS])
{
	out[0] = mgf_read(0x7000e6d4);		/* PMC_GPU_RG_CNTRL_0: GPU rail clamp */
	out[1] = mgf_read(0x60006280);		/* CLK_OUT_ENB_X: gpu_ref = bit 24 */
	out[2] = mgf_read(0x6000628c);		/* RST_DEVICES_X: gpu = bit 24 */
	out[3] = mgf_read(0x6000667c);		/* PLLP_OUTC: pll_p_out5 in bits 31:16 */
	out[4] = mgf_read(0x70019970);		/* MC_CLIENT_HOTRESET_CTRL_1: GPU = bit 2 */
	out[5] = mgf_read(0x70019974);		/* MC_CLIENT_HOTRESET_STAT_1: GPU = bit 2 */
}
