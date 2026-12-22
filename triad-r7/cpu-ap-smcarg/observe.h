/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef MOCHA_AP_SMCARG_OBSERVE_H
#define MOCHA_AP_SMCARG_OBSERVE_H

#include <stdio.h>
#include <video.h>

#define MOCHA_BOARD_FACTS 27
#define MOCHA_AP_CALLS 3
#define MOCHA_AP_SMC (8 * MOCHA_AP_CALLS)

/* ../cpu-board-facts/facts.c, unchanged: 21 register loads and 6 CP15/CPSR reads; it writes only f[]. */
extern void mocha_board_facts(u32 out[MOCHA_BOARD_FACTS]);

/*
 * The three registration calls' records, written only by mab_smc() in the
 * staged ap-board.c (build.py). Per call, 8 words: calls so far, fn, arg1,
 * arg2, CPSR before the call, then r0, r1, r2 as the call returned them.
 * Initialised to 0 and all-ones words.
 */
extern u32 mocha_ap_smc[MOCHA_AP_SMC];

/*
 * Called on the BSP in place of the Windows dispatch, after the publisher
 * (winprobe_install_acpi) has run and the Windows loader was verified from
 * the RAM ESP. Copies the three records (RAM only), shows them as two lines
 * per call in call order, each pair with its own checksum, then the same 27
 * read-only values as the December 12 and 13 images, then stops. The record
 * lines and the "reading" line are flushed to the screen before any register
 * is read. Windows is not started and this function does not return.
 */
static noinline __noreturn void mocha_show_ap_facts(void)
{
	u32 f[MOCHA_BOARD_FACTS], s[MOCHA_AP_SMC], sum = 0;

	puts("Mocha R7 | SMC argument probe, then board facts (read only)\n");
	for (int j = 0; j < MOCHA_AP_SMC; ++j)
		s[j] = mocha_ap_smc[j];
	for (int c = 0; c < MOCHA_AP_CALLS; ++c) {
		const u32 *r = &s[8 * c];
		u32 ssum = 0;

		for (int j = 0; j < 8; ++j)
			ssum = (ssum << 1 | ssum >> 31) ^ r[j];
		printf("smc calls=%08x fn=%08x a1=%08x a2=%08x cpsr=%08x\n", r[0], r[1], r[2], r[3], r[4]);
		printf("smc out r0=%08x r1=%08x r2=%08x sum=%08x\n", r[5], r[6], r[7], ssum);
	}
	puts("reading 21 registers and 6 CPU values\n");
	video_sync_all();
	mocha_board_facts(f);
	for (int i = 0; i < MOCHA_BOARD_FACTS; ++i)
		sum = (sum << 1 | sum >> 31) ^ f[i];
	puts("begin schema=board-facts/1\n");
	printf("cpu cpsr=%08x midr=%08x mpidr=%08x\n", f[0], f[1], f[2]);
	printf("cp15 sctlr=%08x actlr=%08x nsacr=%08x\n", f[3], f[4], f[5]);
	printf("soc hidrev=%08x mc_sec0=%08x\n", f[6], f[7]);
	printf("pmc toggle=%08x status=%08x\n", f[8], f[9]);
	printf("flow cluster=%08x\n", f[10]);
	printf("flow cpu1 halt=%08x csr=%08x\n", f[11], f[12]);
	printf("flow cpu2 halt=%08x csr=%08x\n", f[13], f[14]);
	printf("flow cpu3 halt=%08x csr=%08x\n", f[15], f[16]);
	printf("gicd ctlr=%08x typer=%08x iidr=%08x\n", f[17], f[18], f[19]);
	printf("gicd isen0=%08x itgt0=%08x\n", f[20], f[21]);
	printf("gicc ctlr=%08x pmr=%08x bpr=%08x\n", f[22], f[23], f[24]);
	printf("gicc hppir=%08x iidr=%08x\n", f[25], f[26]);
	printf("end result=read sum=%08x\n", sum);
	puts("Mocha R7 | arg probe done | Windows will not start | hold power to turn off\n");
	video_sync_all();
	for (;;)
		asm volatile("wfi");
}

#endif
