// SPDX-License-Identifier: GPL-2.0+
/* External SD writes for the 15035 card. Keep the verified board read/init path. */
#define __wrap_mmc_send_cmd original_sd_command
#define __wrap_blk_dwrite original_readonly_write
#define start_windows start_checked_sd
#include "card.c"
#undef start_windows
#undef __wrap_blk_dwrite
#undef __wrap_mmc_send_cmd
#include <linux/delay.h>

#define CARD_SECTORS 122138624ULL
#define SCRATCH_LBA 2047U
#define ESP_START 2048U
#define ESP_COUNT 409600U
#define OS_START 673792U
#define OS_COUNT 121462784U
#define CSD_WP (BIT(13) | BIT(12))
#define R1_ERRORS (GENMASK(31, 19) | BIT(16) | BIT(15) | BIT(13) | BIT(3))
#ifdef MOCHA_EMMC_BCB
#define EMMC_BASE 0x700b0600UL
#define MSC_FIRST 69632U
#define MSC_SECTORS 4U
static struct blk_desc *bcb_disk;
static bool bcb_active;

static bool bcb_range(lbaint_t lba, lbaint_t count)
{
	return count && lba >= MSC_FIRST && lba - MSC_FIRST < MSC_SECTORS &&
	       count <= MSC_SECTORS - (lba - MSC_FIRST);
}
#endif

static struct mmc *selected_mmc;
static struct blk_desc *selected_disk;
static enum { WR_CLOSED, WR_SCRATCH, WR_WINDOWS } write_phase;
#ifndef MOCHA_SD_BOARD_DRIVER
static u8 marker[512] __aligned(ARCH_DMA_MINALIGN);
static u8 original[512] __aligned(ARCH_DMA_MINALIGN);
#endif
static u32 write_r1;
static unsigned int write_commands;

static bool inside(lbaint_t lba, lbaint_t count, lbaint_t first, lbaint_t length)
{
	return count && lba >= first && lba - first < length && count <= length - (lba - first);
}

static bool writable_range(lbaint_t lba, lbaint_t count)
{
	if (write_phase == WR_SCRATCH)
		return lba == SCRATCH_LBA && count == 1;
	return write_phase == WR_WINDOWS && (inside(lba, count, ESP_START, ESP_COUNT) ||
					    inside(lba, count, OS_START, OS_COUNT));
}

int __wrap_mmc_send_cmd(struct mmc *mmc, struct mmc_cmd *cmd, struct mmc_data *data)
{
	u32 op = cmd->cmdidx;
	int ret;

#ifdef MOCHA_EMMC_BCB
	if (mmc && dev_read_addr(mmc->dev) == EMMC_BASE) {
		if (!bcb_active) {
			app_cmd = false;
			return -EACCES;
		}
		if ((op == MMC_CMD_WRITE_SINGLE_BLOCK || op == MMC_CMD_WRITE_MULTIPLE_BLOCK) &&
		    (!data || !bcb_range(cmd->cmdarg, data->blocks))) {
			app_cmd = false;
			return -EACCES;
		}
		return __real_mmc_send_cmd(mmc, cmd, data);
	}
#endif
	if (op != MMC_CMD_WRITE_SINGLE_BLOCK && op != MMC_CMD_WRITE_MULTIPLE_BLOCK)
		return original_sd_command(mmc, cmd, data);
	if (mmc != selected_mmc || !mmc || dev_read_addr(mmc->dev) != SD_BASE ||
	    app_cmd || !IS_SD(mmc) || !mmc->high_capacity || mmc->write_bl_len != 512 ||
	    (mmc->csd[3] & CSD_WP) || !data || !data->src || data->blocksize != 512 ||
	    data->flags != MMC_DATA_WRITE || (op == MMC_CMD_WRITE_SINGLE_BLOCK) != (data->blocks == 1) ||
	    !writable_range(cmd->cmdarg, data->blocks)) {
		app_cmd = false;
		return -EACCES;
	}
	write_commands++;
	ret = __real_mmc_send_cmd(mmc, cmd, data);
	if (ret)
		return ret;
	write_r1 = cmd->response[0];
	return (write_r1 & R1_ERRORS) ? -EIO : 0;
}

unsigned long __real_blk_dwrite(struct blk_desc *, lbaint_t, lbaint_t, const void *);
unsigned long __wrap_blk_dwrite(struct blk_desc *desc, lbaint_t lba, lbaint_t count, const void *data)
{
#ifdef MOCHA_EMMC_BCB
	if (desc && desc == bcb_disk && bcb_active && bcb_range(lba, count))
		return __real_blk_dwrite(desc, lba, count, data);
#endif
	if (!desc || desc != selected_disk || !data || !writable_range(lba, count))
		return 0;
	return __real_blk_dwrite(desc, lba, count, data);
}

static bool expected_layout(struct blk_desc *desc, const struct disk_partition *esp)
{
	static const u8 disk_guid[16] = { 0x1c, 0x96, 0x22, 0x8f, 0x94, 0x95, 0x93, 0x53,
		0xb1, 0x78, 0xe8, 0x38, 0x33, 0x40, 0x42, 0x99 };
	u32 crc = 0, i;

	if (desc->lba != CARD_SECTORS || desc->blksz != 512 || !desc->removable || desc->hwpart ||
	    desc->uclass_id != UCLASS_MMC || !desc->bdev || esp->start != ESP_START || esp->size != ESP_COUNT ||
	    strcmp(esp->uuid, "503a0e71-93a2-5946-beb2-4bf588ce53f1"))
		return false;
	if (blk_dread(desc, 1, 1, sector) != 1 || memcmp(sector, "EFI PART", 8) ||
	    memcmp(sector + 56, disk_guid, 16) || get_unaligned_le64(sector + 24) != 1 ||
	    get_unaligned_le64(sector + 32) != CARD_SECTORS - 1 || get_unaligned_le64(sector + 72) != 2 ||
	    get_unaligned_le32(sector + 80) != 128 || get_unaligned_le32(sector + 84) != 128 ||
	    get_unaligned_le32(sector + 88) != 0x0466fb61)
		return false;
	/* The verified table fixes every partition extent and both allowed volume GUIDs. */
	for (i = 2; i < 34; i++) {
		if (blk_dread(desc, i, 1, sector) != 1)
			return false;
		crc = crc32(crc, sector, sizeof(sector));
	}
	return crc == 0x0466fb61;
}

#ifndef MOCHA_SD_BOARD_DRIVER
static bool read_scratch(struct blk_desc *desc)
{
	blkcache_invalidate(desc->uclass_id, desc->devnum);
	return blk_dread(desc, SCRATCH_LBA, 1, sector) == 1;
}

static bool put_scratch(struct blk_desc *desc, const u8 *expected)
{
	bool wrote = blk_dwrite(desc, SCRATCH_LBA, 1, expected) == 1;
	bool read = read_scratch(desc);

	return wrote && read && !memcmp(sector, expected, sizeof(sector));
}

static bool probe_write(struct blk_desc *desc)
{
	unsigned int i;
	bool wrote, restored;

	for (i = 0; i < sizeof(marker); i++)
		marker[i] = (u8)(0x6d + 71 * i);
	memcpy(marker, "Mocha SDMMC3 15035", sizeof("Mocha SDMMC3 15035"));
	if (!read_scratch(desc))
		return false;
	/* A duplicate probe can restore a marker left by loss of power. The accepted
	 * card has only zeros at this LBA, outside GPT, ESP, MSR and Windows. */
	if (memcmp(sector, original, sizeof(sector)) && memcmp(sector, marker, sizeof(sector))) {
		puts("SD scratch has unexpected contents; write skipped\n");
		return false;
	}
	write_phase = WR_SCRATCH;
	if (!memcmp(sector, marker, sizeof(sector)) && !put_scratch(desc, original)) {
		write_phase = WR_CLOSED;
		return false;
	}
	wrote = put_scratch(desc, marker);
	restored = put_scratch(desc, original);
	write_phase = WR_CLOSED;
	printf("SD CMD24 write-read=%u restore-read=%u commands=%u R1=%08x\n",
	       wrote, restored, write_commands, write_r1);
	return wrote && restored;
}
#endif

#ifdef MOCHA_EMMC_BCB
int mocha_clear_bcb(void)
{
	ofnode node = ofnode_path(EMMC_PATH);
	struct udevice *dev;
	struct mmc *mmc;
	struct blk_desc *desc;
	struct disk_partition info = { 0 };
	static u8 zero[MSC_SECTORS * 512] __aligned(ARCH_DMA_MINALIGN);
	int ret;

	if (!ofnode_valid(node) || !ofnode_is_enabled(node)) {
		puts("BCB: eMMC node unavailable\n");
		return -ENODEV;
	}
	ret = uclass_get_device_by_ofnode(UCLASS_MMC, node, &dev);
	if (ret) {
		printf("BCB: eMMC probe errno=%d\n", ret);
		return ret;
	}
	mmc = mmc_get_mmc_dev(dev);
	if (!mmc) {
		puts("BCB: eMMC device missing\n");
		return -ENODEV;
	}
	bcb_active = true;
	ret = mmc_init(mmc);
	if (ret) {
		bcb_active = false;
		printf("BCB: eMMC init errno=%d\n", ret);
		return ret;
	}
	desc = mmc_get_blk_desc(mmc);
	ret = desc ? part_get_info(desc, 10, &info) : -ENODEV;
	if (ret || info.start != MSC_FIRST || info.size < MSC_SECTORS) {
		printf("BCB: misc lookup rc=%d start=%llu size=%llu\n", ret,
		       (unsigned long long)info.start, (unsigned long long)info.size);
		ret = ret ? ret : -EINVAL;
	} else {
		bcb_disk = desc;
		ret = blk_dwrite(desc, info.start, MSC_SECTORS, zero) == MSC_SECTORS ? 0 : -EIO;
		bcb_disk = NULL;
		printf("BCB: cleared misc %llu+%u rc=%d\n",
		       (unsigned long long)info.start, MSC_SECTORS, ret);
	}
	/* Leave the card uninitialised so the EFI block scan does not expose eMMC. */
	mmc->has_init = 0;
	bcb_active = false;
	return ret;
}
#endif

#ifdef MOCHA_SD_WP_PIN
bool mocha_sd_prepare_wp(struct mmc *card);
bool mocha_sd_wp_ready(void);
void mocha_sd_restore_wp(void);
#endif
void start_windows(struct blk_desc *, const struct disk_partition *);
void start_checked_sd(struct blk_desc *desc, const struct disk_partition *esp)
{
	struct udevice *host = desc->bdev ? dev_get_parent(desc->bdev) : NULL;
	struct mmc *mmc;
	u32 present;
	int wp;

	if (!host || dev_read_addr(host) != SD_BASE || !expected_layout(desc, esp)) {
		puts("SD write check stopped: card identity or GPT mismatch\n");
		return;
	}
	mmc = mmc_get_mmc_dev(host);
	if (!mmc || !IS_SD(mmc) || !mmc->high_capacity || mmc->write_bl_len != 512)
		return;
	present = readl((void *)(SD_BASE + 0x24));
	wp = mmc_getwp(mmc);
	printf("SD WP_LEVEL=%u PRESENT=%08x CSD_PERM=%u CSD_TMP=%u\n", !!(present & BIT(19)),
	       present, !!(mmc->csd[3] & BIT(13)), !!(mmc->csd[3] & BIT(12)));
	if ((mmc->csd[3] & CSD_WP) || (wp != 0 && wp != -ENOSYS)) {
		printf("SD protection asserted: board/card, wp=%d\n", wp);
		return;
	}
#ifdef MOCHA_SD_WP_PIN
	if (!mocha_sd_prepare_wp(mmc))
		goto restore_pin;
	blkcache_invalidate(desc->uclass_id, desc->devnum);
	if (mmc_get_blk_desc(mmc) != desc || !expected_layout(desc, esp)) {
		puts("PCC2 card identity changed after rescan\n");
		goto restore_pin;
	}
#endif
	selected_mmc = mmc;
	selected_disk = desc;
#ifdef MOCHA_SD_BOARD_DRIVER
	write_phase = WR_WINDOWS;
	start_windows(desc, esp);
#else
	if (probe_write(desc)) {
		puts("SD SLOT WRITE / READ / RESTORE PASS\nWindows starts in 20 seconds\n");
		video_sync_all();
		mdelay(20000);
#ifdef MOCHA_SD_WP_PIN
		if (!mocha_sd_wp_ready()) {
			puts("PCC2 WP_LEVEL lost before Windows\n");
			goto restore_pin;
		}
#endif
		write_phase = WR_WINDOWS;
		start_windows(desc, esp);
	}
#endif
#ifdef MOCHA_SD_WP_PIN
restore_pin:
	mocha_sd_restore_wp();
#endif
	write_phase = WR_CLOSED;
	selected_disk = NULL;
	selected_mmc = NULL;
}
