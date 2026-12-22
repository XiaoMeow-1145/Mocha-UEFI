// SPDX-License-Identifier: GPL-2.0+
/* Tegra124 SDMMC3_WP_N on the optional PCC2 input of the Mocha board. */
#include <dm.h>
#include <dm/read.h>
#include <mmc.h>
#include <stdio.h>
#include <video.h>
#include <asm/io.h>
#include <linux/delay.h>

#ifdef CONFIG_SOUND
#error "The PCC2 trial requires the Mocha firmware profile with audio disabled"
#endif

#define SD3 0x700b0400UL
#define PRESENT (SD3 + 0x24)
#define WP_LEVEL BIT(19)
#define PCC2_PAD 0x700032acUL
#define PCC_CNF 0x6000d700UL /* GPIO CC, bank 7, port 0 */
#define PCC_OE (PCC_CNF + 0x10)
#define PCC_INT_EN (PCC_CNF + 0x50)
#define PCC_MASK_CNF (PCC_CNF + 0x80)
#define PCC2 BIT(2)
#define PAD_FUNC 3U
#define SDMMC3_FUNC 2U
#define PAD_PULL_UP (2U << 2)
#define PAD_TRISTATE BIT(4)
#define PAD_INPUT BIT(5)
#define PAD_LOCK BIT(7)
#define PCC2_POR 0x38U
#define CAR_AUDIO_RST 0x60006358UL
#define CAR_AUDIO_CLK 0x60006360UL
#define I2S4 BIT(6) /* CAR V-bank, clock ID 102 drives the PCC2 POR function */
#define PAD_CONFIG 0x3fU
#define WP_INPUT (SDMMC3_FUNC | PAD_PULL_UP | PAD_TRISTATE | PAD_INPUT)
#define REG32(addr) readl((void __iomem *)(addr))

static bool pad_changed, old_gpio;
static u32 old_pad;

int mocha_sd_reset_for_wp(struct udevice *dev);
bool mocha_sd_prepare_wp(struct mmc *card);
bool mocha_sd_wp_ready(void);
void mocha_sd_restore_wp(void);
void mocha_sd_wp_at_ebs(void);

static bool wp_high(void)
{
	return !!(REG32(PRESENT) & WP_LEVEL);
}

static bool i2s4_pad_idle(void)
{
	unsigned int i;

	/* Both functions use the same pull and input-only pad configuration. The
	 * stock loader leaves I2S4 out of reset even with its module clock off. */
	for (i = 0; i < 5; i++) {
		if ((REG32(CAR_AUDIO_CLK) & I2S4) || REG32(PCC2_PAD) != PCC2_POR ||
		    ((REG32(PCC_CNF) | REG32(PCC_OE) | REG32(PCC_INT_EN)) & PCC2))
			return false;
		if (i < 4)
			udelay(1000);
	}
	return true;
}

static bool wp_route(void)
{
	if (old_pad == PCC2_POR && (REG32(CAR_AUDIO_CLK) & I2S4))
		return false;
	return (REG32(PCC2_PAD) & PAD_CONFIG) == WP_INPUT && !(REG32(PCC_CNF) & PCC2);
}

bool mocha_sd_wp_ready(void)
{
	unsigned int i, high = 0;

	/* The receiver may briefly read low while a new route or reset settles. */
	for (i = 0; i < 20; i++) {
		if (pad_changed && !wp_route())
			return false;
		high = wp_high() ? high + 1 : 0;
		if (high == 5)
			return true;
		udelay(1000);
	}
	return false;
}

void mocha_sd_restore_wp(void)
{
	u32 pad;
	bool restored;

	if (!pad_changed)
		return;
	/* A GPIO input owner can retake the pad before restoring its pinmux. */
	if (old_gpio)
		writel((PCC2 << 8) | PCC2, (void __iomem *)PCC_MASK_CNF);
	pad = REG32(PCC2_PAD);
	writel((pad & ~PAD_CONFIG) | (old_pad & PAD_CONFIG), (void __iomem *)PCC2_PAD);
	restored = (REG32(PCC2_PAD) & PAD_CONFIG) == (old_pad & PAD_CONFIG) &&
		   !!(REG32(PCC_CNF) & PCC2) == old_gpio;
	printf("PCC2 restore=%u WP_LEVEL=%u\n", restored, wp_high());
	pad_changed = false;
}

bool mocha_sd_prepare_wp(struct mmc *card)
{
	struct udevice *host;
	u32 cid[4], present;
	bool before, routed, after_reset, after_scan;
	int err;

	if (!card || !card->has_init || !card->dev || dev_read_addr(card->dev) != SD3 ||
	    !of_machine_is_compatible("xiaomi,mocha") || !IS_SD(card) ||
	    !card->high_capacity || card->write_bl_len != 512 ||
	    (card->csd[3] & (BIT(13) | BIT(12))) || mmc_getcd(card) <= 0)
		return false;
	host = card->dev;
	present = REG32(PRESENT);
	if (present & 3)
		return false;
	before = !!(present & WP_LEVEL);
	old_pad = REG32(PCC2_PAD);
	old_gpio = !!(REG32(PCC_CNF) & PCC2);
	printf("PCC2 pad=%08x gpio=%u oe=%u irq=%u WP_LEVEL=%u\n", old_pad, old_gpio,
	       !!(REG32(PCC_OE) & PCC2), !!(REG32(PCC_INT_EN) & PCC2), before);
	if (!before) {
		/* The OEM unused configuration is high impedance with its receiver off.
		 * An already selected SDMMC3 input is also safe to bias. Leave active
		 * GPIO output/interrupt owners and other active peripheral inputs alone. */
		bool unused = (old_pad & (PAD_TRISTATE | PAD_INPUT)) == PAD_TRISTATE;
		bool sd_input = !old_gpio &&
			(old_pad & (PAD_FUNC | PAD_TRISTATE | PAD_INPUT)) ==
			(SDMMC3_FUNC | PAD_TRISTATE | PAD_INPUT);
		/* This firmware owns the pads and has no audio driver. A clocked I2S4
		 * or a pad already claimed by GPIO must keep its current route. */
		bool audio_idle = false;
		if (old_pad == PCC2_POR && !old_gpio && !(REG32(PCC_OE) & PCC2)) {
			u32 clocks = REG32(CAR_AUDIO_CLK), resets = REG32(CAR_AUDIO_RST);
			printf("PCC2 POR I2S4 clock=%u reset=%u\n", !!(clocks & I2S4), !!(resets & I2S4));
			audio_idle = !(clocks & I2S4) && i2s4_pad_idle();
		}
		if ((old_pad & PAD_LOCK) || (old_gpio && (REG32(PCC_OE) & PCC2)) ||
		    (REG32(PCC_INT_EN) & PCC2) || (!unused && !sd_input && !audio_idle)) {
			puts("PCC2 occupied or locked. Test stopped\n");
			return false;
		}
		pad_changed = true;
		writel((old_pad & ~PAD_CONFIG) | WP_INPUT, (void __iomem *)PCC2_PAD);
		if ((REG32(PCC2_PAD) & PAD_CONFIG) != WP_INPUT)
			return false;
		if (old_gpio)
			writel(PCC2 << 8, (void __iomem *)PCC_MASK_CNF);
		if (!wp_route())
			return false;
	}
	mdelay(20);
	routed = mocha_sd_wp_ready();
	printf("PCC2 WP before=%u routed=%u PRESENT=%08x pad=%08x\n", before, routed,
	       REG32(PRESENT), REG32(PCC2_PAD));
	if (!routed)
		return false;

	/* Same controller reset and card enumeration as the board's normal driver.
	 * Capture the pin after host reset, then again with the card selected. */
	memcpy(cid, card->cid, sizeof(cid));
	err = mocha_sd_reset_for_wp(host);
	if (err || (readb((void __iomem *)(SD3 + 0x2f)) & 1)) {
		printf("PCC2 host reset failed rc=%d\n", err);
		return false;
	}
	after_reset = mocha_sd_wp_ready();
	card->has_init = 0;
	err = mmc_init(card);
	after_scan = !err && mocha_sd_wp_ready();
	printf("PCC2 WP after-reset=%u after-rescan=%u rc=%d\n", after_reset, after_scan, err);
	return after_reset && after_scan && card->dev == host && mmc_get_mmc_dev(host) == card &&
	       mmc_getcd(card) > 0 && IS_SD(card) &&
	       card->high_capacity && card->write_bl_len == 512 &&
	       !memcmp(cid, card->cid, sizeof(cid)) && !(card->csd[3] & (BIT(13) | BIT(12)));
}

void mocha_sd_wp_at_ebs(void)
{
	/* The CAR U-bank enable/reset for SDMMC3 has clock ID 69. */
	if ((REG32(0x60006018UL) & BIT(5)) && !(REG32(0x6000600cUL) & BIT(5))) {
		u32 present = REG32(PRESENT);
		printf("PCC2 Windows handoff WP_LEVEL=%u PRESENT=%08x\n", !!(present & WP_LEVEL), present);
	} else {
		puts("PCC2 Windows handoff: SD clock inactive\n");
	}
	video_sync_all();
}
