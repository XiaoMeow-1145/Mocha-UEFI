/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef MOCHA_GPU_FACTS_OBSERVE_H
#define MOCHA_GPU_FACTS_OBSERVE_H

#include <i2c.h>
#include <linux/delay.h>
#include <stdio.h>
#include <video.h>

#define MOCHA_GPU_MMIO		6
#define MOCHA_GPU_PMIC		6
#define MOCHA_GPU_VALUES	(MOCHA_GPU_MMIO + 1 + MOCHA_GPU_PMIC)
#define MOCHA_GPU_NOT_READ	0x80000000u

/* gpu-facts.c: six register loads; it writes only out[]. */
extern void mocha_gpu_facts(u32 out[MOCHA_GPU_MMIO]);

/*
 * Called on the BSP after the Windows image was verified to come from the RAM
 * ESP, right before it is started (the place of ../cpu-board-facts). Each
 * "reading" line is flushed to the screen before the reads it announces, so a
 * read that stops the CPU leaves that line last.
 *
 * The PMIC is the TPS65913 at 0x58 on logical I2C bus 0 (I2C5). It is looked
 * up exactly as board/xiaomi/mocha/mocha.c pin_mux_mmc() does on every boot.
 * Each byte is one dm_i2c_reg_read(): a register pointer, then one data byte.
 * No PMIC register is written. Topology 0x44, SMPS45 control 0x28 and voltage
 * 0x2b are read, then again in reverse order (the order of
 * ../gpu-smps45-state/state.c). The first failure ends the PMIC part; bytes
 * not read print as 80000000. "sum" covers all 13 values.
 */
static noinline void mocha_show_gpu_facts(void)
{
	static const u8 regs[MOCHA_GPU_PMIC] = { 0x44, 0x28, 0x2b, 0x2b, 0x28, 0x44 };
	u32 f[MOCHA_GPU_VALUES], sum = 0;
	struct udevice *pmic = NULL;
	int i, v;

	puts("\nMocha R7 | GPU facts before Windows (read only)\n");
	puts("reading 6 registers\n");
	video_sync_all();
	mocha_gpu_facts(f);
	puts("begin schema=gpu-facts/1\n");
	printf("pmc gpu_rg=%08x\n", f[0]);
	printf("car enb_x=%08x rst_x=%08x pllp_outc=%08x\n", f[1], f[2], f[3]);
	printf("mc hotrst_ctrl1=%08x hotrst_stat1=%08x\n", f[4], f[5]);
	puts("reading PMIC 0x58 on I2C bus 0\n");
	video_sync_all();
	for (i = 0; i < MOCHA_GPU_PMIC; ++i)
		f[MOCHA_GPU_MMIO + 1 + i] = MOCHA_GPU_NOT_READ;
	f[MOCHA_GPU_MMIO] = i2c_get_chip_for_busnum(0, 0x58, 1, &pmic);
	for (i = 0; !f[MOCHA_GPU_MMIO] && i < MOCHA_GPU_PMIC; ++i) {
		v = dm_i2c_reg_read(pmic, regs[i]);
		f[MOCHA_GPU_MMIO + 1 + i] = v;
		if (v < 0)
			break;
	}
	for (i = 0; i < MOCHA_GPU_VALUES; ++i)
		sum = (sum << 1 | sum >> 31) ^ f[i];
	printf("pmic chip=%08x\n", f[6]);
	printf("pmic r44=%08x r28=%08x r2b=%08x\n", f[7], f[8], f[9]);
	printf("pmic r2b=%08x r28=%08x r44=%08x\n", f[10], f[11], f[12]);
	printf("end result=read sum=%08x\n", sum);
	puts("Mocha R7 | read only | Windows continues in 30 seconds\n");
	video_sync_all();
	mdelay(30000);
}

#endif
