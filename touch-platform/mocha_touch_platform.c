// SPDX-License-Identifier: GPL-2.0+
/* Boot services only. The opt-in board tree leaves the generic I2C4 driver
 * disabled so discovery and EFI runtime use the same exclusive packet engine.
 * Xiaomi mocha-kk-oss commit 79b4898e25fe3b506ff902e182b47068598c838a.
 */
#ifdef MOCHA_TOUCH_BOOT_HOST_TEST
#include "test_boot_io.h"
#else
#include <clk.h>
#include <dm.h>
#include <dm/ofnode.h>
#include <efi_loader.h>
#include <reset.h>
#include <stdio.h>
#include <asm/arch/clock.h>
#include <asm/arch/pinmux.h>
#include <asm/arch-tegra/tegra.h>
#include <asm/gpio.h>
#include <asm/io.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <palmas.h>
#include <power/pmic.h>

static unsigned counter_frequency(void)
{
	unsigned freq;

	asm volatile("mrc p15, 0, %0, c14, c0, 0" : "=r"(freq));
	return freq;
}
#endif
#include "mocha_touch_hw.h"
#include "mocha_touch_platform.h"

/* Provided by the EFI glue. It validates complete MMIO descriptors when
 * SetVirtualAddressMap runs. Each slot begins strictly inside its page. */
efi_status_t mocha_touch_add_mmio(void **slot, u32 len);

#define MASTER_PATH	"/i2c@7000c700"
#define PMIC_PATH	"/i2c@7000d000/tps65913@58"
#define OWNER_PATH	"/mocha-touch-firmware"
#define GPIO_PATH	"/gpio@6000d000"
#define CAR_PATH	"/clock@60006000"
#define LDO3_CTRL	0x54
#define LDO3_VSEL	0x55
#define LDO3_ENABLE	1U
#define LDO3_STATUS	0x10U
#define LDO3_3V3	49U
#define SMPS10_BYPASS	2U
#define SMPS10_BOOST	4U
#define SMPS10_5V	8U
#define PAD_MASK	0x3fU /* mux, pull, tristate and input enable */
#define PAD_LOCK	(1U << 7)
#define DDC_RCV_HIGH	BIT(9) /* RCV_SEL on Tegra124 DDC_SCL/SDA only */
#define DDC_PAD_MASK	(PAD_MASK | DDC_RCV_HIGH)
#define PK4		84U
#define PR7		143U
#define PV4		172U
#define PV5		173U

struct pin_state {
	struct gpio_desc desc;
	unsigned gpio, pad;
	u32 config, direction, value, pad_mask, pad_value, irq_enable;
	bool claimed;
};

static struct {
	enum mt_boot_stage stage;
	struct mt_i2c_trace trace;
	int first_fault;
	struct clk clk;
	struct reset_ctl reset;
	struct udevice *pmic;
	struct pin_state scl_pin, sda_pin, rst_pin, irq_pin;
	unsigned old_source;
	int old_vsel, old_upstream;
	bool single_attempt, prepared, controller_changed, reset_requested;
	bool was_enabled, was_reset, rail_enabled_here, voltage_changed, upstream_changed;
} boot;

unsigned int mocha_touch_platform_stage(void)
{
	return boot.stage;
}

int mocha_touch_platform_fault(void)
{
	return boot.first_fault;
}

static int record_fault(enum mt_boot_stage stage, int error)
{
	if (!boot.first_fault) {
		boot.stage = stage;
		boot.first_fault = error;
	}
	mocha_touch_hw.offline = 1;
	return error;
}

void mocha_touch_boot_delay_ms(unsigned int ms)
{
	mdelay(ms);
}

static void *i2c_reg(unsigned offset)
{
	return (void *)(MT_I2C_PHYS + offset);
}

static void *car_reg(unsigned offset)
{
	return (void *)(MT_CAR_PHYS + offset);
}

static void *pad_reg(unsigned pad)
{
	return (void *)(NV_PA_APB_MISC_BASE + 0x3000 + pad * 4UL);
}

/* Tegra124 bank stride 0x100, 4 ports per bank, 8 pins per port. */
static void *gpio_reg(unsigned gpio, unsigned field)
{
	return (void *)(NV_PA_GPIO_BASE + (gpio >> 5) * 0x100UL +
			((gpio >> 3) & 3U) * 4 + field);
}

void mocha_touch_platform_i2c_trace(struct mt_i2c_trace *out)
{
	*out = boot.trace;
}

/* Read-only boot samples, taken with the DDC pads still in I2C mode. */
static unsigned sample_i2c(unsigned *packet, unsigned *fifo, unsigned *lines,
			   unsigned *irq)
{
	if (!mt_clock_live())
		return 0;
	*packet = readl(i2c_reg(MT_PACKET_STATUS));
	*fifo = readl(i2c_reg(MT_FIFO_STATUS));
	*lines = readl(gpio_reg(PV4, 0x30)); /* PV4 and PV5 share GPIO_IN. */
	*irq = readl(i2c_reg(MT_INT_STATUS));
	return 1;
}

static bool matches_binding(ofnode node, const char *name, const char *cells,
			    const char *path, unsigned first, int polarity)
{
	struct ofnode_phandle_args args;

	if (ofnode_parse_phandle_with_args(node, name, cells, 0, 0, &args))
		return false;
	return ofnode_equal(args.node, ofnode_path(path)) &&
	       args.args_count == (polarity < 0 ? 1 : 2) && args.args[0] == first &&
	       (polarity < 0 || args.args[1] == (unsigned)polarity);
}

static int validate_tree(ofnode master, ofnode owner)
{
	fdt_size_t len = 0;

	if (!of_machine_is_compatible("xiaomi,mocha") || !ofnode_valid(master) ||
	    !ofnode_valid(owner) || !ofnode_is_enabled(owner) || ofnode_is_enabled(master) ||
	    !ofnode_device_is_compatible(owner, "xiaomi,mocha-touch-firmware") ||
	    !ofnode_device_is_compatible(master, "nvidia,tegra124-i2c") ||
	    ofnode_get_addr_size_index(master, 0, &len) != MT_I2C_PHYS || len != 0x100 ||
	    ofnode_read_u32_default(master, "clock-frequency", 0) != 400000 ||
	    !matches_binding(master, "clocks", "#clock-cells", CAR_PATH, 103, -1) ||
	    !matches_binding(master, "resets", "#reset-cells", CAR_PATH, 103, -1) ||
	    !matches_binding(owner, "reset-gpios", "#gpio-cells", GPIO_PATH, PK4, 1) ||
	    !matches_binding(owner, "irq-gpios", "#gpio-cells", GPIO_PATH, PR7, 1) ||
	    !matches_binding(owner, "scl-gpios", "#gpio-cells", GPIO_PATH, PV4, 0) ||
	    !matches_binding(owner, "sda-gpios", "#gpio-cells", GPIO_PATH, PV5, 0))
		return -ENODEV;
	return 0;
}

static int claim_pin(struct pin_state *p, ofnode owner, const char *name,
		     unsigned gpio, unsigned pad, u32 pad_mask, u32 pad_value, unsigned flags)
{
	unsigned old = readl(pad_reg(pad));
	unsigned bit = BIT(gpio & 7U);
	int ret;

	if ((old & PAD_LOCK) && (old & pad_mask) != pad_value)
		return -EBUSY;
	p->gpio = gpio;
	p->pad = pad;
	p->pad_mask = pad_mask;
	p->pad_value = old & pad_mask;
	p->config = readl(gpio_reg(gpio, 0)) & bit;
	p->direction = readl(gpio_reg(gpio, 0x10)) & bit;
	p->value = readl(gpio_reg(gpio, 0x20)) & bit;
	p->irq_enable = readl(gpio_reg(gpio, 0x50)) & bit;
	/* Reserve through DM before changing an inherited pad or GPIO IRQ. On
	 * Tegra a request without direction leaves CNF and the latch untouched. */
	ret = gpio_request_by_name_nodev(owner, name, 0, &p->desc, 0);
	if (ret)
		return ret;
	p->claimed = true;
	if (p->irq_enable)
		clrbits_le32(gpio_reg(gpio, 0x50), bit);
	if (flags) {
		ret = dm_gpio_set_dir_flags(&p->desc, flags);
		if (ret)
			return ret;
	}
	if ((old & pad_mask) != pad_value)
		clrsetbits_le32(pad_reg(pad), pad_mask, pad_value);
	if (!flags)
		clrbits_le32(gpio_reg(gpio, 0), bit); /* SFIO I2C4 */
	if ((readl(pad_reg(pad)) & pad_mask) != pad_value ||
	    (readl(gpio_reg(gpio, 0x50)) & bit) ||
	    !!(readl(gpio_reg(gpio, 0)) & bit) != !!flags ||
	    (flags && !!(readl(gpio_reg(gpio, 0x10)) & bit) != !!(flags & GPIOD_IS_OUT)))
		return -EIO;
	return 0;
}

static void release_pin(struct pin_state *p)
{
	unsigned bit = BIT(p->gpio & 7U);

	if (!p->claimed)
		return;
	dm_gpio_free(NULL, &p->desc);
	clrsetbits_le32(gpio_reg(p->gpio, 0x20), bit, p->value);
	clrsetbits_le32(gpio_reg(p->gpio, 0x10), bit, p->direction);
	clrsetbits_le32(pad_reg(p->pad), p->pad_mask, p->pad_value);
	clrsetbits_le32(gpio_reg(p->gpio, 0), bit, p->config);
	clrsetbits_le32(gpio_reg(p->gpio, 0x50), bit, p->irq_enable);
	p->claimed = false;
}

static int update_pmic(unsigned reg, unsigned mask, unsigned value)
{
	int old = pmic_reg_read(boot.pmic, reg);
	int ret;

	if (old < 0)
		return old;
	ret = pmic_reg_write(boot.pmic, reg, (old & ~mask) | value);
	if (ret)
		return ret;
	old = pmic_reg_read(boot.pmic, reg);
	return old < 0 ? old : ((old & mask) == value ? 0 : -EIO);
}

static int prepare_rail(void)
{
	int ret, ctrl, vsel, upstream;

	boot.stage = MT_BOOT_PMIC;
	ret = uclass_get_device_by_of_path(UCLASS_PMIC, PMIC_PATH, &boot.pmic);
	if (ret || !device_is_compatible(boot.pmic, "ti,tps65913"))
		return ret ? ret : -ENODEV;
	ctrl = pmic_reg_read(boot.pmic, LDO3_CTRL);
	vsel = pmic_reg_read(boot.pmic, LDO3_VSEL);
	if (ctrl < 0 || vsel < 0)
		return ctrl < 0 ? ctrl : vsel;
	if (ctrl & (LDO3_ENABLE | LDO3_STATUS)) {
		if ((vsel & 0x3fU) != LDO3_3V3)
			return -ERANGE;
		if (ctrl & LDO3_STATUS)
			return 0;
	}
	/* Xiaomi wires LDO3_IN to SMPS10_OUT2 and specifies exactly 5 V
	 * for both outputs. Palmas uses BOOST for OUT2, SWITCH for OUT1.
	 * Keep SWITCH, sleep settings and the external bypass path intact. */
	boot.stage = MT_BOOT_UPSTREAM;
	upstream = pmic_reg_read(boot.pmic, SMPS10_CTRL);
	if (upstream < 0)
		return upstream;
	boot.old_upstream = upstream & (SMPS10_BOOST | SMPS10_5V);
	if (boot.old_upstream != (SMPS10_BOOST | SMPS10_5V)) {
		if (upstream & SMPS10_BYPASS)
			return -EBUSY;
		boot.upstream_changed = true;
		ret = update_pmic(SMPS10_CTRL, SMPS10_BOOST | SMPS10_5V,
				  SMPS10_BOOST | SMPS10_5V);
		if (ret)
			return ret;
	}
	boot.stage = MT_BOOT_LDO;
	if (!(ctrl & LDO3_ENABLE)) {
		boot.old_vsel = vsel & 0x3fU;
		if (boot.old_vsel != LDO3_3V3) {
			/* An I2C NAK may follow a successful register write. */
			boot.voltage_changed = true;
			ret = update_pmic(LDO3_VSEL, 0x3fU, LDO3_3V3);
			if (ret)
				return ret;
		}
		boot.rail_enabled_here = true;
		ret = update_pmic(LDO3_CTRL, LDO3_ENABLE, LDO3_ENABLE);
		if (ret)
			return ret;
	}
	mdelay(160);
	ctrl = pmic_reg_read(boot.pmic, LDO3_CTRL);
	return ctrl < 0 ? ctrl : (ctrl & LDO3_STATUS ? 0 : -ETIMEDOUT);
}

static int wait_clear(unsigned reg, unsigned mask)
{
	unsigned i;

	for (i = 0; i < 1000; i++) {
		if (!(readl(i2c_reg(reg)) & mask))
			return 0;
		udelay(5);
	}
	return -ETIMEDOUT;
}

/* Only the controller we reset is allowed a settling interval. Keep the
 * firmware-owner check and runtime GetVariable nonblocking at entry. */
static int wait_packet_ready(void)
{
	struct mt_packet_state state;
	unsigned int us;
	int ret;

	for (us = 0; ; us += 10) {
		ret = mt_idle_state(&state);
		if (ret != -EBUSY || us == 10000)
			break;
		udelay(10);
	}
	if (!ret)
		return 0;
	if (ret == -EIO) {
		boot.stage = MT_BOOT_PACKET_CONFIG;
	} else if (ret == -EBUSY) {
		unsigned int fifo = state.fifo & 0xff;

		if ((fifo & 0xf0) == MT_FIFO_EMPTY)
			boot.stage = MT_BOOT_RX_FIFO;
		else if (fifo & 0x0f)
			boot.stage = MT_BOOT_BOTH_FIFOS;
		else
			boot.stage = MT_BOOT_TX_FIFO;
		printf("MTCH I2C4 idle timeout: packet=%08x fifo=%08x normal=%08x irq=%08x load=%08x\n",
		       state.packet, state.fifo, readl(i2c_reg(MT_STATUS)),
		       readl(i2c_reg(MT_INT_STATUS)), readl(i2c_reg(MT_CONFIG_LOAD)));
	}
	return ret;
}

static int reset_controller(void)
{
	int ret;

	ret = reset_assert(&boot.reset);
	if (ret)
		return ret;
	udelay(2);
	ret = reset_deassert(&boot.reset);
	if (ret)
		return ret;
	udelay(2);
	if (!mt_clock_live())
		return -ENODEV;
	writel(MT_PACKET_CONFIG, i2c_reg(MT_CONFIG));
	writel(0, i2c_reg(MT_INT_MASK));
	writel(MT_FAST_DIV, i2c_reg(MT_CLK_DIV));
	setbits_le32(i2c_reg(MT_SLAVE_CONFIG), 0x6); /* NEWSL | NACK */
	writel(0xfc, i2c_reg(MT_SLAVE_ADDR1));
	writel(0, i2c_reg(MT_SLAVE_ADDR2));
	writel((7U << 5) | 3U, i2c_reg(MT_FIFO_CTRL)); /* TX threshold 7, flush FIFOs */
	ret = wait_clear(MT_FIFO_CTRL, 3);
	if (ret) {
		boot.stage = MT_BOOT_FIFO_FLUSH;
		return ret;
	}
	writel(MT_INT_CLEAR, i2c_reg(MT_INT_STATUS));
	writel(1, i2c_reg(MT_CONFIG_LOAD)); /* T124 requires master shadow load */
	ret = wait_clear(MT_CONFIG_LOAD, 1);
	if (ret) {
		boot.stage = MT_BOOT_CONFIG_LOAD;
		return ret;
	}
	return wait_packet_ready();
}

/* Inspect the interface selected by the previous owner before changing CAR. */
static int inherited_controller_active(void)
{
	if (readl(i2c_reg(MT_INT_MASK)))
		return 1;
	if (readl(i2c_reg(MT_CONFIG)) & MT_PACKET_MODE)
		return !!(readl(i2c_reg(MT_PACKET_STATUS)) & MT_PACKET_BUSY);
	return !!(readl(i2c_reg(MT_STATUS)) & MT_BUS_BUSY);
}

static int prepare_controller(ofnode master)
{
	struct mt_runtime *hw = &mocha_touch_hw;
	unsigned long parent;
	unsigned divisor, cntfrq;
	int ret;

	ret = clk_get_by_name_nodev(master, "div-clk", &boot.clk);
	if (ret || boot.clk.id != 103)
		return ret ? ret : -ENODEV;
	ret = reset_get_by_index_nodev(master, 0, &boot.reset);
	if (ret)
		return ret;
	boot.reset_requested = true;
	if (boot.reset.id != 103)
		return -ENODEV;
	parent = clock_get_rate(CLOCK_ID_PERIPH); /* PLLP */
	if (parent < 83200000 || parent > 1500000000)
		return -ERANGE;
	/* I2C4 CAR has an INTEGER 16-bit divider, unlike the U7.1 divider in
	 * common U-Boot clock_get_periph_rate(). SCL = PLLP/(D+1)/(8*26).
	 * Round source down to stay at or below the OEM 400 kHz. */
	divisor = DIV_ROUND_UP(parent, 83200000UL);
	hw->source = divisor - 1;
	cntfrq = counter_frequency();
	if (cntfrq < 100000 || cntfrq > 1000000000)
		return -ERANGE;
	hw->timeout_ticks = cntfrq / 100; /* 10 ms */
	hw->i2c = (void *)MT_I2C_PHYS;
	hw->car = (void *)MT_CAR_PHYS;
	hw->gpio = (void *)MT_GPIO_PHYS;
	boot.was_enabled = !!(readl(car_reg(MT_CAR_ENABLE)) & MT_CAR_BIT);
	boot.was_reset = !!(readl(car_reg(MT_CAR_RESET)) & MT_CAR_BIT);
	boot.old_source = readl(car_reg(MT_CAR_SOURCE)) & MT_CLK_SOURCE_MASK;
	if (boot.was_enabled && !boot.was_reset && inherited_controller_active())
		return -EBUSY;
	boot.stage = MT_BOOT_CONTROLLER;
	boot.controller_changed = true;
	ret = reset_assert(&boot.reset);
	if (ret)
		return ret;
	ret = clk_enable(&boot.clk);
	if (ret)
		return ret;
	udelay(2);
	clrsetbits_le32(car_reg(MT_CAR_SOURCE), MT_CLK_SOURCE_MASK, hw->source);
	udelay(2);
	return reset_controller();
}

void mocha_touch_platform_abort(void)
{
	struct mt_runtime *hw = &mocha_touch_hw;
	int ctrl;

	hw->offline = 1;
	hw->sealed_addr = 0;
	boot.prepared = false;
	if (boot.controller_changed) {
		reset_assert(&boot.reset);
		clrsetbits_le32(car_reg(MT_CAR_SOURCE), MT_CLK_SOURCE_MASK, boot.old_source);
		if (!boot.was_enabled)
			clk_disable(&boot.clk);
		if (!boot.was_reset)
			reset_deassert(&boot.reset);
		boot.controller_changed = false;
	}
	if (boot.reset_requested) {
		reset_free(&boot.reset);
		boot.reset_requested = false;
	}
	if (boot.rail_enabled_here) {
		update_pmic(LDO3_CTRL, LDO3_ENABLE, 0);
		mdelay(2);
		ctrl = pmic_reg_read(boot.pmic, LDO3_CTRL);
		if (ctrl >= 0 && !(ctrl & (LDO3_ENABLE | LDO3_STATUS)))
			boot.rail_enabled_here = false;
	}
	if (boot.voltage_changed && !boot.rail_enabled_here &&
	    !update_pmic(LDO3_VSEL, 0x3fU, boot.old_vsel))
		boot.voltage_changed = false;
	if (boot.upstream_changed && !boot.rail_enabled_here &&
	    !update_pmic(SMPS10_CTRL, SMPS10_BOOST | SMPS10_5V, boot.old_upstream))
		boot.upstream_changed = false;
	release_pin(&boot.rst_pin);
	release_pin(&boot.irq_pin);
	release_pin(&boot.sda_pin);
	release_pin(&boot.scl_pin);
}

/* Keep the S7040 startup/reset minimum. Xiaomi's mXT probe additionally
 * waits about 1 s for active-low CHG on cold power-up. A quiet line at
 * the deadline is not a chip identity or a reason to veto discovery. */
static int wait_startup(void)
{
	unsigned elapsed;
	int active;

	mdelay(200);
	for (elapsed = 200; ; elapsed += 10) {
		active = dm_gpio_get_value(&boot.irq_pin.desc);
		if (active < 0)
			return active;
		if (active || elapsed == 1000)
			return 0;
		mdelay(10);
	}
}

static int register_span(enum mt_boot_stage stage, void **slot, u32 len)
{
	efi_status_t status;

	boot.stage = stage;
	status = mocha_touch_add_mmio(slot, len);
	if (status == EFI_SUCCESS)
		return 0;
	if (status == EFI_OUT_OF_RESOURCES)
		return -ENOMEM;
	if (status == EFI_INVALID_PARAMETER)
		return -EINVAL;
	return -EIO;
}

int mocha_touch_platform_init(void)
{
	struct mt_runtime *hw = &mocha_touch_hw;
	ofnode master = ofnode_path(MASTER_PATH), owner = ofnode_path(OWNER_PATH);
	int ret;

	if (boot.single_attempt)
		return -EALREADY;
	boot.single_attempt = true;
	boot.stage = MT_BOOT_TREE;
	ret = validate_tree(master, owner);
	if (ret)
		return ret;
	/* Mocha LineageOS selects the high receiver on both DDC inputs. */
	boot.stage = MT_BOOT_PIN_OWNER;
	ret = claim_pin(&boot.scl_pin, owner, "scl-gpios", PV4, PMUX_PINGRP_DDC_SCL_PV4,
			DDC_PAD_MASK, DDC_RCV_HIGH | 0x20, 0);
	if (!ret)
		ret = claim_pin(&boot.sda_pin, owner, "sda-gpios", PV5, PMUX_PINGRP_DDC_SDA_PV5,
				DDC_PAD_MASK, DDC_RCV_HIGH | 0x20, 0);
	if (ret)
		goto fail;
	/* Xiaomi pinctrl-tegra124.c gives SAFE=RSVD2 for PR7 and SAFE=GMI
	 * for PK4. The Tegra GPIO CNF bit selects the actual GPIO path. */
	boot.stage = MT_BOOT_IRQ_PIN;
	ret = claim_pin(&boot.irq_pin, owner, "irq-gpios", PR7, PMUX_PINGRP_KB_ROW7_PR7,
			PAD_MASK, 0x29, GPIOD_IS_IN); /* RSVD2, pull up, input */
	if (ret)
		goto fail;
	boot.stage = MT_BOOT_RESET_PIN;
	ret = claim_pin(&boot.rst_pin, owner, "reset-gpios", PK4, PMUX_PINGRP_PK4,
			PAD_MASK, 0x02, GPIOD_IS_OUT | GPIOD_IS_OUT_ACTIVE); /* GMI, active LOW */
	if (ret)
		goto fail;
	ret = dm_gpio_get_value(&boot.rst_pin.desc); /* DM reads output latch, active-low */
	if (ret != 1) {
		ret = ret < 0 ? ret : -EIO;
		goto fail;
	}
	ret = prepare_rail();
	if (ret)
		goto fail;
	mdelay(20);
	boot.stage = MT_BOOT_RELEASE;
	ret = dm_gpio_set_value(&boot.rst_pin.desc, 0); /* release reset */
	if (!ret)
		ret = dm_gpio_get_value(&boot.rst_pin.desc);
	if (ret) {
		ret = ret < 0 ? ret : -EIO;
		goto fail;
	}
	ret = wait_startup();
	if (ret)
		goto fail;
	boot.stage = MT_BOOT_CLOCK;
	ret = prepare_controller(master);
	if (ret)
		goto fail;
	ret = register_span(MT_BOOT_MAP_CAR, &hw->car, 0x70);
	if (!ret)
		ret = register_span(MT_BOOT_MAP_GPIO, &hw->gpio, 4);
	if (!ret)
		ret = register_span(MT_BOOT_MAP_I2C, &hw->i2c, 0x70);
	if (ret)
		goto fail;
	boot.stage = MT_BOOT_DISCOVERY;
	boot.prepared = true;
	return 0;
fail:
	/* On a setup failure preserve the last accessible state before rollback. */
	if (boot.controller_changed && sample_i2c(&boot.trace.before_packet, &boot.trace.before_fifo,
						 &boot.trace.before_lines, &boot.trace.before_irq)) {
		boot.trace.flags = MT_TRACE_BEFORE | MT_TRACE_HARD_ERROR;
		boot.trace.result = ret;
	}
	mocha_touch_platform_abort();
	return ret;
}

/* Retain a matched pair from one transaction. The first hard fault outranks
 * the first success, which outranks a normal missing-address NAK. Keep both
 * outcome flags even when their transactions belong to different addresses. */
static void finish_trace(struct mt_i2c_trace *t, int ret)
{
	struct mt_runtime *hw = &mocha_touch_hw;
	unsigned seen = boot.trace.flags & (MT_TRACE_SAW_NAK | MT_TRACE_SAW_SUCCESS);

	t->result = ret;
	if (ret == -ENXIO)
		t->flags |= MT_TRACE_SAW_NAK;
	else if (!ret)
		t->flags |= MT_TRACE_SAW_SUCCESS;
	else
		t->flags |= MT_TRACE_HARD_ERROR;
	if (sample_i2c(&t->after_packet, &t->after_fifo, &t->after_lines, &t->after_irq))
		t->flags |= MT_TRACE_AFTER;
	if (hw->wire_queued || hw->wire_irq)
		t->after_irq = hw->wire_irq; /* IRQ as seen by the transfer, before W1C. */
	if (hw->wire_queued)
		t->flags |= MT_TRACE_QUEUED;
	if (!boot.trace.flags ||
	    ((t->flags & MT_TRACE_HARD_ERROR) && !(boot.trace.flags & MT_TRACE_HARD_ERROR)) ||
	    (!ret && !(boot.trace.flags & (MT_TRACE_HARD_ERROR | MT_TRACE_SAW_SUCCESS)))) {
		boot.trace = *t;
		boot.trace.flags |= seen;
	} else {
		boot.trace.flags |= t->flags & (MT_TRACE_SAW_NAK | MT_TRACE_SAW_SUCCESS);
	}
}

int mocha_touch_boot_xfer(void *ctx, unsigned char addr, const unsigned char *w,
			 unsigned nw, unsigned char *r, unsigned nr)
{
	struct mt_runtime *hw = &mocha_touch_hw;
	struct mt_i2c_trace t = { .address = addr };
	int ret;

	if (ctx || !boot.prepared || hw->sealed_addr || hw->offline)
		return -ENODEV;
	if (sample_i2c(&t.before_packet, &t.before_fifo, &t.before_lines, &t.before_irq))
		t.flags |= MT_TRACE_BEFORE;
	ret = mt_transfer(addr, w, nw, r, nr, 1);
	if (ret == -EINVAL)
		return ret;
	finish_trace(&t, ret);
	if (ret == -ENXIO) {
		/* A missing board population is expected during discovery. Wait at
		 * least two clocks after NAK before the boot-only reset/reload. */
		int recover;

		udelay(10);
		boot.stage = MT_BOOT_XFER_FAULT;
		recover = reset_controller();
		if (recover)
			return record_fault(boot.stage, recover);
		boot.stage = MT_BOOT_DISCOVERY;
		return ret; /* Absent address, controller ready for the next probe. */
	}
	if (ret)
		return record_fault(MT_BOOT_XFER_FAULT, ret);
	return ret;
}

int mocha_touch_platform_seal(unsigned char addr)
{
	struct mt_runtime *hw = &mocha_touch_hw;
	int ret;

	/* A decoder can still call seal after a hard fault on the other
	 * candidate; preserve that first failure rather than relabeling it. */
	if (!boot.prepared || hw->sealed_addr || hw->offline)
		return -EINVAL;
	boot.stage = MT_BOOT_SEAL;
	if (addr != MT_ADDR_RMI && addr != MT_ADDR_MXT)
		return record_fault(MT_BOOT_SEAL, -EINVAL);
	ret = mt_idle();
	if (ret)
		return record_fault(MT_BOOT_SEAL, ret);
	hw->sealed_addr = addr;
	boot.stage = MT_BOOT_SEALED;
	return 0;
}
