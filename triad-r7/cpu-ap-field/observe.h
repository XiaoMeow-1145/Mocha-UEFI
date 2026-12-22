/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef MOCHA_AP_FIELD_OBSERVE_H
#define MOCHA_AP_FIELD_OBSERVE_H

#include <stdio.h>
#include <video.h>

#define MOCHA_BOARD_FACTS 27

/* ../cpu-board-facts/facts.c, unchanged: 21 register loads and 6 CP15/CPSR reads; it writes only f[]. */
extern void mocha_board_facts(u32 out[MOCHA_BOARD_FACTS]);

/*
 * Called on the BSP in place of the Windows dispatch: after the publisher
 * (winprobe_install_acpi) has run, so after CPU1-3 were started and gated,
 * and after the Windows loader was verified to come from the RAM ESP. Prints
 * the same 27 read-only values, in the same lines, as the December 12 image,
 * then stops. Windows is not started and this function does not return.
 * The "reading" line is flushed to the screen first, so a read that stops
 * the CPU leaves it as the last line; all reads happen before the next line.
 */
static noinline __noreturn void mocha_show_ap_facts(void)
{
	u32 f[MOCHA_BOARD_FACTS], sum = 0;

	puts("\nMocha R7 | board facts after the CPU1-3 launch (read only)\n");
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
	puts("Mocha R7 | AP gate test done | Windows will not start | hold power to turn off\n");
	video_sync_all();
	for (;;)
		asm volatile("wfi");
}

#endif
