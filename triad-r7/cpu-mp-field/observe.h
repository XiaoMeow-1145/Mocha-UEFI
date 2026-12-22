/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef MOCHA_MP_OBSERVE_H
#define MOCHA_MP_OBSERVE_H

#include <efi_loader.h>
#include <linux/delay.h>
#include <stdio.h>
#include <video.h>

/* The freestanding query runs in EFI calling context with the live SystemTable. */
extern efi_status_t EFIAPI mocha_mp_inventory(efi_handle_t image,
                                              struct efi_system_table *table);

/* Called on the BSP after verifying the Windows image came from the RAM ESP. */
static noinline void mocha_show_mp(void)
{
	efi_status_t result;

	puts("\nMocha R7 | CPU firmware inventory before Windows\n");
	result = EFI_CALL(mocha_mp_inventory(NULL, &systab));
	printf("Mocha R7 | query rc=%08lx | Windows continues in 15 seconds\n",
	       (unsigned long)result);
	video_sync_all();
	mdelay(15000);
}

#endif
