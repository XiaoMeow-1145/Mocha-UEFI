// SPDX-License-Identifier: GPL-2.0+
/* Show the original Windows stop parameters for this particular diagnostic card. */
#include <blk.h>
#include <dm.h>
#include <dm/read.h>
#include <linux/errno.h>
#include <part.h>
#include <stdio.h>
#include <video.h>
#include "crashcontrol_read_view.h"

static struct udevice *boot_card;
static bool mismatch;

static int read_from_sd(void *ctx, unsigned long long lba, unsigned char out[512])
{
	struct blk_desc *desc = ctx;
	if (lba >= desc->lba)
		return -EINVAL;
	return blk_dread(desc, lba, 1, out) == 1 ? 0 : -EIO;
}

long sd_crash_read(struct udevice *dev, lbaint_t start, lbaint_t count, void *buf, long actual)
{
	if (!boot_card || dev != boot_card || actual <= 0)
		return actual;
	if (mismatch || (lbaint_t)actual > count || cc_view_read(start, actual, buf)) {
		if (!mismatch) {
			printf("SD diagnostic read mismatch at %llu; stopped\n", (unsigned long long)start);
			video_sync_all();
		}
		mismatch = true;
		return -EIO;
	}
	return actual;
}

void __real_start_windows(struct blk_desc *desc, const struct disk_partition *esp);
void __wrap_start_windows(struct blk_desc *desc, const struct disk_partition *esp)
{
	int rc;
	if (!desc->bdev || desc->blksz != 512 || desc->uclass_id != UCLASS_MMC ||
	    dev_read_addr(dev_get_parent(desc->bdev)) != 0x700b0400UL) {
		puts("Unexpected SD controller for crash diagnostics\n");
		return;
	}
	rc = cc_view_check(desc->lba, read_from_sd, desc);
	if (rc) {
		printf("SD Windows diagnostic data changed, rc=%d\n", rc);
		video_sync_all();
		return;
	}
	boot_card = desc->bdev;
	puts("SD verified. Windows crash parameters enabled for this boot.\n");
	video_sync_all();
	__real_start_windows(desc, esp);
	boot_card = NULL;
}
