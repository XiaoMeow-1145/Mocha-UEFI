// SPDX-License-Identifier: GPL-2.0+
/*
 * Mocha: a ResetSystem run-time service that resets the board.
 *
 * U-Boot's weak efi_reset_system() returns to the caller after ExitBootServices. Windows 15035 then stops
 * with a bugcheck at the end of a shutdown. This one does what the Android kernel does for a plain reboot
 * (arch/arm/mach-tegra/common.c, tegra_assert_system_reset): clear the boot-mode bits of PMC_SCRATCH0, set
 * MAIN_RST in PMC_CNTRL. Every reset type, a shutdown too, is a whole-board reset in this version.
 *
 * The PMC window is registered with the touch code's scoped run-time MMIO list (mocha_touch_map.c), because
 * the board's SetVirtualAddressMap refuses U-Boot's own efi_add_runtime_mmio() list. If that list is not
 * rebased, the slot is NULL and this function returns, as the placeholder did.
 */
#include <efi_loader.h>
#include <asm/io.h>

#define PMC_PHYS	0x7000e400UL
#define PMC_CNTRL	0x00
#define PMC_SCRATCH0	0x50
#define PMC_SPAN	0x54
#define MAIN_RST	0x00000010U
#define BOOT_MODES	0xc0000002U	/* recovery, bootloader, forced recovery */

efi_status_t mocha_touch_add_mmio(void **slot, u32 len);

static void *mocha_reset_pmc __efi_runtime_data = (void *)PMC_PHYS;

efi_status_t efi_reset_system_init(void)
{
	/* A refusal leaves the firmware as it was: the slot stays physical until the map is committed,
	 * and a slot that is not in the list is never rebased, so drop it. */
	if (mocha_touch_add_mmio(&mocha_reset_pmc, PMC_SPAN) != EFI_SUCCESS)
		mocha_reset_pmc = NULL;
	return EFI_SUCCESS;
}

void __efi_runtime EFIAPI efi_reset_system(enum efi_reset_type reset_type, efi_status_t reset_status,
					   unsigned long data_size, void *reset_data)
{
	u8 *pmc = mocha_reset_pmc;

	if (!pmc)
		return;
	writel(readl(pmc + PMC_SCRATCH0) & ~BOOT_MODES, pmc + PMC_SCRATCH0);
	writel(readl(pmc + PMC_CNTRL) | MAIN_RST, pmc + PMC_CNTRL);
	for (;;)
		;
}
