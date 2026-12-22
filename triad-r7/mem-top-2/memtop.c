// SPDX-License-Identifier: GPL-2.0+
/*
 * Mocha: hand the usable part of the protected-RAM reservation to the OS.
 *
 * The board configuration keeps the top 225 MiB of RAM out of every memory map
 * (CONFIG_TEGRA_PRAM_SIZE). Android on this tablet runs with mem=2006M@2048M and
 * its kernel uses RAM up to 0xfd2fffff; only what lies above is not ordinary RAM.
 *
 * Version 2. Version 1 released the range during EFI start-up, before the CPU
 * publisher allocated its parking pages; EFI allocates from the top, the pages
 * landed at 0xfd2f0000, above the launcher's limit (MAL_PAGE_HIGH, 0xf1f00000),
 * and CPU1-3 were refused: one CPU on the board (2026-12-22). Now the release
 * happens at the first efi_set_watchdog(), which do_bootefi_exec() calls just
 * before it starts the Boot Manager: every allocation of the firmware itself,
 * the parking pages and the ACPI tables included, is made before that, where
 * it was made in the image that ran with four CPUs.
 *
 * After U-Boot has relocated below the reservation as it always did, this
 * tests every page of [reservation start, 0xfd300000) through
 * the data cache and back from RAM. Only if every page holds two different
 * patterns is the range released: lmb_free() returns it to the allocator and
 * to the EFI memory map as conventional memory. Otherwise nothing changes.
 */
#include <config.h>
#include <cpu_func.h>
#include <efi_loader.h>
#include <lmb.h>
#include <asm/global_data.h>
#include <asm/io.h>
#include <linux/sizes.h>

DECLARE_GLOBAL_DATA_PTR;

#define MOCHA_RAM_LIMIT	0xfd300000UL	/* first byte Android's kernel does not use */
#define MOCHA_RAM_FLOOR	0xe0000000UL	/* the reservation never starts below this */

efi_status_t __real_efi_set_watchdog(unsigned long timeout);

/* 0 not run, 1 released, 2 unexpected layout, 3 a page failed, 4 allocator refused */
u32 mocha_memtop_state;
u32 mocha_memtop_start;
u32 mocha_memtop_bad;

/* Start of the range to release, or 0. top == 0 means RAM ends at 4 GiB. */
noinline ulong mocha_memtop_range(u64 top, u64 pram)
{
	u64 start;

	if (!top)
		top = 0x100000000ULL;
	if (!pram || pram > top)
		return 0;
	start = top - pram;
	if (start & 0xfff || start < MOCHA_RAM_FLOOR || start >= MOCHA_RAM_LIMIT ||
	    top < MOCHA_RAM_LIMIT)
		return 0;
	return (ulong)start;
}

static void pass(ulong start, ulong end, u32 salt)
{
	ulong a;

	for (a = start; a < end; a += 0x1000) {
		writel(a ^ salt, (void *)a);
		writel(~(a ^ salt), (void *)(a + 0xffc));
	}
	flush_dcache_range(start, end);
	invalidate_dcache_range(start, end);
}

/* 0 when every page read back both patterns from RAM, else the first bad page. */
noinline ulong mocha_memtop_probe(ulong start, ulong end)
{
	static const u32 salt[2] = { 0x5a17c3e9, 0xa5e83c16 };
	ulong a;
	int i;

	for (i = 0; i < 2; i++) {
		pass(start, end, salt[i]);
		for (a = start; a < end; a += 0x1000)
			if (readl((void *)a) != (a ^ salt[i]) ||
			    readl((void *)(a + 0xffc)) != ~(a ^ salt[i]))
				return a;
	}
	return 0;
}

noinline void mocha_memtop_release(void)
{
	ulong start = mocha_memtop_range(gd->ram_top, gd->pram_size);

	if (!start) {
		mocha_memtop_state = 2;
		return;
	}
	mocha_memtop_start = start;
	mocha_memtop_bad = mocha_memtop_probe(start, MOCHA_RAM_LIMIT);
	if (mocha_memtop_bad) {
		mocha_memtop_state = 3;
		return;
	}
	mocha_memtop_state = lmb_free(start, MOCHA_RAM_LIMIT - start, LMB_NONE) ? 4 : 1;
}

/* Once, at the first call: do_bootefi_exec(), after every allocation of the firmware. */
efi_status_t __wrap_efi_set_watchdog(unsigned long timeout)
{
	if (!mocha_memtop_state)
		mocha_memtop_release();
	return __real_efi_set_watchdog(timeout);
}
