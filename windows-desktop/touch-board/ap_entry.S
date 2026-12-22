/* SPDX-License-Identifier: GPL-2.0+ */
/*
 * Mocha R7 application-processor reset entry (A32).
 *
 * Reached from the Tegra EVP reset vector with MMU and caches off. Selects the
 * per-CPU mailbox by MPIDR Aff0, enables the banked GICv2 CPU interface and
 * continues into parking protocol v1 at mailbox + 0x800.
 *
 * The CPU state prefix mirrors __invalidate_cpu_state() in the mocha kernel
 * (arch/arm/mach-tegra/headsmp.S, Cortex-A15 branch): drop stale exclusives,
 * set ACTLR.SMP, then enable the I-cache and branch prediction through SCTLR.
 *
 * mocha_ap_entry_params holds the three physical bases patched by
 * mocha_ap_start(): mailbox array, banked GICC, trace array. Each AP indexes
 * both arrays with Aff0 << 12. Nothing here reads a mailbox before the code
 * selects it, so the boot CPU's invalid page is never touched.
 */
.syntax unified
.arch armv7-a
.arm
.section .text.mocha_ap, "ax", %progbits
.balign 4
.global mocha_ap_entry
.type mocha_ap_entry, %function
mocha_ap_entry:
	cpsid	aif, #0x13			@ SVC with IRQ/FIQ masked
	clrex					@ stale exclusives must not leak in
	mrc	p15, 0, r1, c0, c0, 5		@ MPIDR
	and	r1, r1, #0xff			@ Aff0 is the CPU index
	ldr	r12, =mocha_ap_entry_params
	ldr	r0, [r12]			@ mailbox page array
	ldr	r2, [r12, #4]			@ banked GICC base
	ldr	r3, [r12, #8]			@ trace page array
	mov	r4, r1, lsl #12
	add	r0, r0, r4
	add	r3, r3, r4
	mrc	p15, 0, r4, c1, c0, 1		@ ACTLR
	orr	r4, r4, #(1 << 6)		@ SMP
	mcr	p15, 0, r4, c1, c0, 1
	isb
	mov	r4, #1
	str	r4, [r2, #0x00]			@ GICC_CTLR
	mov	r4, #0xff
	str	r4, [r2, #0x04]			@ GICC_PMR
	mov	r4, #0
	str	r4, [r2, #0x08]			@ GICC_BPR
	mrc	p15, 0, r4, c1, c0, 0		@ SCTLR
	orr	r4, r4, #0x1800			@ I-cache + branch prediction
	mcr	p15, 0, r4, c1, c0, 0
	isb
	dsb	sy
	add	r12, r0, #0x800
	bx	r12				@ parking_v1 copy, mailbox + 0x800
.size mocha_ap_entry, . - mocha_ap_entry
.ltorg
.global mocha_ap_entry_text_end
mocha_ap_entry_text_end:

.section .data.mocha_ap, "aw", %progbits
.balign 4
.global mocha_ap_entry_params
mocha_ap_entry_params:
	.word	0				@ mailbox page array
	.word	0				@ banked GICC base
	.word	0				@ trace page array
.global mocha_ap_entry_end
mocha_ap_entry_end:

.section .note.GNU-stack, "", %progbits
