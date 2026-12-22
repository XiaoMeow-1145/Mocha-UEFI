// SPDX-License-Identifier: GPL-2.0+
/* The same physical SD probe calls this entry in the RAM diagnostic build. */
#include <blk.h>
#include <blkmap.h>
#include <cpu_func.h>
#include <dm/device.h>
#include <efi_loader.h>
#include <part.h>
#include <stdio.h>
#include <video.h>
#include "mocha_winacpi.h"

#ifdef MOCHA_SD_BOARD_PE
#include <asm/io.h>
#include <dm.h>
#include <dm/read.h>
#include <linux/errno.h>
#include <mmc.h>
#endif

extern u8 diagnostic_media[], diagnostic_media_end[];

#ifdef MOCHA_SD_BOARD_PE
static void start_ram_windows(void)
#else
void start_windows(struct blk_desc *sd, const struct disk_partition *part)
#endif
{
	struct winprobe_acpi acpi = {};
	struct efi_event *timer = NULL;
	struct efi_device_path *device = NULL, *file = NULL;
	struct efi_loaded_image *loaded;
	struct udevice *ram = NULL;
	efi_handle_t image = NULL;
	efi_status_t status;
	const char *stage = "EFI services";
	char partition[24], expected[32], actual[32];
	unsigned long bytes = diagnostic_media_end - diagnostic_media;
	int ret;

#ifndef MOCHA_SD_BOARD_PE
	printf("Mocha 15035 RAM diagnostics; physical SD %d:1 %s\n", sd->devnum, part->uuid);
#endif
	status = efi_init_obj_list();
	if (status != EFI_SUCCESS)
		goto done;
	stage = "board FDT";
	status = efi_install_fdt(EFI_FDT_USE_INTERNAL);
	if (status != EFI_SUCCESS)
		goto done;
	stage = "SDMMC3 ACPI";
	status = winprobe_install_acpi(&acpi, &timer, false);
	if (status != EFI_SUCCESS)
		goto done;
	stage = "RAM disk";
	ret = blkmap_create_ramdisk("sd-diagnostics", (ulong)diagnostic_media, bytes, &ram);
	if (ret) {
		printf("RAM disk setup errno=%d\n", ret);
		status = EFI_DEVICE_ERROR;
		goto done;
	}
	snprintf(partition, sizeof(partition), "%x:1", dev_seq(ram));
	snprintf(expected, sizeof(expected), "blkmap %d:1", dev_seq(ram));
	stage = "RAM ESP boot manager";
	status = efi_dp_from_name("blkmap", partition, "/EFI/BOOT/BOOTARM.EFI", &device, &file);
	if (status != EFI_SUCCESS)
		goto done;
	status = EFI_CALL(efi_load_image(false, efi_root, file, NULL, 0, &image));
	if (status != EFI_SUCCESS)
		goto done;
	stage = "verify RAM ESP";
	status = EFI_CALL(efi_handle_protocol(image, &efi_guid_loaded_image, (void **)&loaded));
	if (status != EFI_SUCCESS)
		goto done;
	if (!loaded->device_handle || !loaded->device_handle->dev) {
		status = EFI_NO_MEDIA;
		goto done;
	}
	status = efi_disk_get_device_name(loaded->device_handle, actual, sizeof(actual));
	if (status != EFI_SUCCESS)
		goto done;
	if (strcmp(actual, expected)) {
		status = EFI_VOLUME_CORRUPTED;
		goto done;
	}
	stage = "start Windows 15035 RAM diagnostics";
	if (!icache_status()) {
		invalidate_icache_all();
		icache_enable();
	}
	if (!icache_status()) {
		status = EFI_UNSUPPORTED;
		goto done;
	}
	printf("Starting signed Windows diagnostics from %s (%lu bytes RAM)\n", actual, bytes);
	video_sync_all();
	status = do_bootefi_exec(image, NULL);
done:
	printf("Diagnostic stopped at %s EFI=%08lx\n", stage, (unsigned long)status);
	video_sync_all();
	if (image)
		EFI_CALL(efi_unload_image(image));
	if (file)
		efi_free_pool(file);
	if (device)
		efi_free_pool(device);
	if (ram)
		blkmap_destroy(ram);
	if (timer)
		EFI_CALL(efi_close_event(timer));
	if (acpi.tables)
		winprobe_remove_acpi(&acpi);
}

#ifdef MOCHA_SD_BOARD_PE
/* Probe the same Tegra host as card.c. Its driver sets the clock, pads, card
 * detect and slot power. Media and partitions are optional for this RAM boot. */
static int prepare_sd_host(void)
{
	ofnode sd = ofnode_path("/sdhci@700b0400");
	ofnode emmc = ofnode_path("/sdhci@700b0600");
	struct udevice *host;
	struct mmc *mmc;
	int ret;

	if (!of_machine_is_compatible("xiaomi,mocha") || !ofnode_valid(sd) ||
	    !ofnode_is_enabled(sd) || !ofnode_device_is_compatible(sd, "nvidia,tegra124-sdhci") ||
	    ofnode_get_addr(sd) != 0x700b0400 || !ofnode_valid(emmc) || ofnode_is_enabled(emmc))
		return -ENODEV;
	ret = uclass_get_device_by_ofnode(UCLASS_MMC, sd, &host);
	if (ret)
		return ret;
	mmc = mmc_get_mmc_dev(host);
	if (!mmc)
		return -ENODEV;
	printf("SDMMC3 host ready cd=%d present=%08x power=%02x clock=%04x CAR=%08x\n",
	       mmc_getcd(mmc), readl((void *)0x700b0424), readb((void *)0x700b0429),
	       readw((void *)0x700b042c), readl((void *)0x600061bc));
	printf("SDMMC3 PV2 cnf=%08x oe=%08x in=%08x\n", readl((void *)0x6000d504),
	       readl((void *)0x6000d514), readl((void *)0x6000d534));
	return 0;
}

void __wrap_main_loop(void)
{
	int ret = prepare_sd_host();

	if (ret)
		printf("Mocha RAM PE: SDMMC3 host probe failed (%d)\n", ret);
	else
		start_ram_windows();
	video_sync_all();
	for (;;)
		asm volatile("wfi");
}
#endif
