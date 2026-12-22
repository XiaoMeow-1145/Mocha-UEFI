/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef MOCHA_AP_IRAM1_OBSERVE_H
#define MOCHA_AP_IRAM1_OBSERVE_H

#include <stdio.h>
#include <video.h>

#define MOCHA_BOARD_FACTS 27
#define MOCHA_AP_IRAM 16
#define MOCHA_IRAM_SHOWN 0x40000090u	/* slots of CPU1-3: 0x40000080 + 16 * n */
#define MOCHA_IRAM_SLOT_WORDS 12

/* ../cpu-board-facts/facts.c, unchanged: 21 register loads and 6 CP15/CPSR reads; it writes only f[]. */
extern void mocha_board_facts(u32 out[MOCHA_BOARD_FACTS]);

/*
 * Written only by mab_smc() in the staged ap-board.c (build.py). Words 0-7:
 * steps done, IRAM checksum before, IRAM words 0 and 1 before, readback
 * differences, readback checksum, differences after the call, entry address
 * written. Words 8-15: calls, fn, arg1, arg2, CPSR before the call, then r0,
 * r1, r2 as the call returned them. Initialised to 0 and all-ones words.
 */
extern u32 mocha_ap_iram[MOCHA_AP_IRAM];

/*
 * Called on the BSP in place of the Windows dispatch, after the publisher
 * (winprobe_install_acpi) has run and the Windows loader was verified from
 * the RAM ESP. Copies the record (RAM only) and reads the IRAM slots of
 * CPU1-3 (12 words, read only; each slot: mark, MPIDR, CPSR, SCTLR as the
 * trampoline found them), shows them as seven lines with three checksums,
 * then the same 27 read-only values as the December 12 and 13 images, then
 * stops. The record lines and the "reading" line are flushed to the screen
 * before any register is read. Windows is not started and this function does
 * not return.
 */
static noinline __noreturn void mocha_show_ap_facts(void)
{
	const volatile u32 *slot = (const volatile u32 *)MOCHA_IRAM_SHOWN;
	u32 f[MOCHA_BOARD_FACTS], s[MOCHA_AP_IRAM], e[MOCHA_IRAM_SLOT_WORDS];
	u32 isum = 0, csum = 0, esum = 0, sum = 0;

	puts("Mocha R7 | IRAM entry, CPU1 only, then board facts (read only)\n");
	for (int j = 0; j < MOCHA_AP_IRAM; ++j)
		s[j] = mocha_ap_iram[j];
	for (int j = 0; j < MOCHA_IRAM_SLOT_WORDS; ++j)
		e[j] = slot[j];
	for (int j = 0; j < 8; ++j) {
		isum = (isum << 1 | isum >> 31) ^ s[j];
		csum = (csum << 1 | csum >> 31) ^ s[8 + j];
	}
	for (int j = 0; j < MOCHA_IRAM_SLOT_WORDS; ++j)
		esum = (esum << 1 | esum >> 31) ^ e[j];
	printf("iram steps=%08x before=%08x w0=%08x w1=%08x\n", s[0], s[1], s[2], s[3]);
	printf("iram bad=%08x tramp=%08x later=%08x entry=%08x sum=%08x\n", s[4], s[5], s[6], s[7], isum);
	printf("smc calls=%08x fn=%08x a1=%08x a2=%08x cpsr=%08x\n", s[8], s[9], s[10], s[11], s[12]);
	printf("smc out r0=%08x r1=%08x r2=%08x sum=%08x\n", s[13], s[14], s[15], csum);
	printf("entry1 mark=%08x mpidr=%08x cpsr=%08x sctlr=%08x\n", e[0], e[1], e[2], e[3]);
	printf("entry2 mark=%08x mpidr=%08x cpsr=%08x sctlr=%08x\n", e[4], e[5], e[6], e[7]);
	printf("entry3 mark=%08x mpidr=%08x cpsr=%08x sctlr=%08x sum=%08x\n", e[8], e[9], e[10], e[11], esum);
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
	puts("Mocha R7 | CPU1 test done | Windows will not start | hold power to turn off\n");
	video_sync_all();
	for (;;)
		asm volatile("wfi");
}

#endif
