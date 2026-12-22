// SPDX-License-Identifier: GPL-2.0+
/* Xiaomi Mocha, vendor-chainloaded U-Boot v2025.10, explicit USB1 variant. */
#include <dm.h>
#include <dm/device-internal.h>
#include <dm/ofnode.h>
#include <dm/uclass-internal.h>
#include <dt-bindings/interrupt-controller/arm-gic.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <linux/iopoll.h>
#include <stdio.h>
#include <time.h>
#include <version.h>
#include <video.h>
#include <asm/arch/clock.h>
#include <asm/arch/tegra.h>
#include <asm/arch-tegra/ap.h>
#include <asm/arch-tegra/clk_rst.h>
#include <asm/arch-tegra/gp_padctrl.h>
#include <asm/arch-tegra/usb.h>
#include <asm/io.h>
#include "../drivers/usb/host/ehci.h"
#include "mocha_winusb.h"

#if !defined(CONFIG_MOCHA_WINPROBE_USB1) || !defined(CONFIG_TARGET_MOCHA) || \
	!defined(CONFIG_TEGRA124) || !defined(CONFIG_USB_EHCI_TEGRA)
#error "USB1 handoff requires the explicit physical Mocha firmware variant"
#endif
#if U_BOOT_VERSION_NUM != 2025 || U_BOOT_VERSION_NUM_PATCH != 10
#error "Recheck the Tegra EHCI driver and EFI/DM teardown before updating U-Boot"
#endif

/* The pinned Tegra driver exports the PHY half of probe without a header. */
struct fdt_usb;
extern int usb_common_init(struct fdt_usb *config, enum usb_init_type init);
extern U_BOOT_DRIVER(usb_ehci);

#define USB1_SIZE		0x4000
#define USB1_SPI		20
#define LIC_BASE		0x60004000
/* Linux drivers/usb/chipidea/bits.h and drivers/usb/phy/phy-tegra-usb.c. */
#define CI_HCCPARAMS_LEN	BIT(17)
#define CI_DCCPARAMS_HC		BIT(8)
#define TEGRA_HOSTPC_PHCD	BIT(22)
#define TEGRA_HOSTPC_ALPD	BIT(24) /* K1 TRM 19.13.1.30, auto clock-down */
#define OTGSC_INT_ENABLE	GENMASK(30, 24)
/* K1 TRM 19.13.1.16-.17: EXTSTS and USBEXTINTR follow DCCPARAMS. */
#define USB1_EXTSTS		(TEGRA_USB1_BASE + 0x128)
#define USB1_EXTINTR		(TEGRA_USB1_BASE + 0x12c)
#define USB1_EXT_IRQS		GENMASK(4, 0)
/* K1 TRM 19.13.2.1-.3: each VBUS/ID sensor has an enable at bit 8*n. */
#define SENSOR_IRQS		(BIT(24) | BIT(16) | BIT(8) | BIT(0))
#define WRAPPER_IRQ_ENABLES	(BIT(9) | BIT(1)) /* PHY clock and wakeup */
/* K1 TRM 19.13.3.20: UTMIP line wakeup interrupt enable. */
#define USB1_UTMIP_PMC_WAKEUP0	(TEGRA_USB1_BASE + 0x84c)
#define UTMIP_LINE_WAKEUP_IE	BIT(0)
#define USB_CLKEN		BIT(6)
#define PLLU_REF_DIS		BIT(29)
#define PLLU_BASE_OVERRIDE	BIT(24)
#define PLLU_FO_USB		BIT(21)
#define EHCI_STS_W1C		GENMASK(5, 0)
#define EHCI_CMD_ACTIVE		(CMD_ASE | CMD_PSE | CMD_IAAD | CMD_RUN)
#define EHCI_STS_STATE		(STS_ASS | STS_PSS | STS_HALT)
#define SWAP_MS			15000
#define POLL_MS			100
/* CAR fields changed by init_utmi_usb_controller() for USB1. */
#define UTMIP_CFG1_FIELDS	(UTMIP_PLLU_ENABLE_DLY_COUNT_MASK | \
	UTMIP_XTAL_FREQ_COUNT_MASK | PLLU_POWERDOWN | PLL_ENABLE_POWERDOWN | \
	PLL_ACTIVE_POWERDOWN)
#define UTMIP_CFG2_FIELDS	(UTMIP_PLLU_STABLE_COUNT_MASK | \
	UTMIP_PLL_ACTIVE_DLY_COUNT_MASK | UTMIP_FORCE_PD_SAMP_A_POWERDOWN)

static struct clk_rst_ctlr *const car = (void *)NV_PA_CLK_RST_BASE;
static struct usb_ctlr *const hc = (void *)TEGRA_USB1_BASE;
static struct ehci_hccr *const caps =
	(void *)(TEGRA_USB1_BASE + offsetof(struct usb_ctlr, cap_length));

static bool reg_is(ofnode node, fdt_addr_t base, fdt_size_t length)
{
	fdt_size_t size;

	return ofnode_get_addr_size_index(node, 0, &size) == base && size == length;
}

static bool string_is(ofnode node, const char *property, const char *value)
{
	const char *str = ofnode_read_string(node, property);

	return str && !strcmp(str, value);
}

static bool usb1_car_ref(ofnode node, const char *property, ofnode provider)
{
	u32 cell;

	return ofnode_read_size(node, property) == 2 * sizeof(cell) &&
		ofnode_equal(ofnode_parse_phandle(node, property, 0), provider) &&
		!ofnode_read_u32_index(node, property, 1, &cell) &&
		cell == PERIPH_ID_USBD;
}

static bool lic_bank0_matches(ofnode lic)
{
	u32 cells[4];

	if (reg_is(lic, LIC_BASE, 0x100))
		return true;
	/* tegra124.dtsi encodes LIC reg as 2+2 cells under its 1+1 root. */
	return !ofnode_read_u32_array(lic, "reg", cells, ARRAY_SIZE(cells)) &&
		!cells[0] && cells[1] == LIC_BASE && !cells[2] && cells[3] == 0x100;
}

/* K1 TRM 3.4.1.4-.5 and 3.4.3.1: the LIC broadcasts ISR | FIR to the
 * vGIC before the legacy CPU_IER/CLASS logic. Those legacy outputs wake a
 * powered-down CPU/vGIC. Ordinary SPI20 delivery uses the OS-owned GIC.
 */
static bool usb1_irq_matches(ofnode node)
{
	ofnode lic, gic;
	u32 spec[3];

	if (ofnode_read_bool(node, "interrupts-extended") ||
	    ofnode_read_size(node, "interrupts") != sizeof(spec) ||
	    ofnode_read_u32_array(node, "interrupts", spec, ARRAY_SIZE(spec)) ||
	    spec[0] != GIC_SPI || spec[1] != USB1_SPI || spec[2] != IRQ_TYPE_LEVEL_HIGH)
		return false;
	/* USB1 is a direct child of the root. Honour a local override. */
	if (!ofnode_read_bool(node, "interrupt-parent"))
		node = ofnode_get_parent(node);
	lic = ofnode_parse_phandle(node, "interrupt-parent", 0);
	if (!ofnode_valid(lic) || !ofnode_is_enabled(lic) ||
	    !ofnode_device_is_compatible(lic, "nvidia,tegra124-ictlr") ||
	    !ofnode_read_bool(lic, "interrupt-controller") ||
	    ofnode_read_u32_default(lic, "#interrupt-cells", 0) != 3 ||
	    !lic_bank0_matches(lic))
		return false;
	gic = ofnode_parse_phandle(lic, "interrupt-parent", 0);
	return ofnode_valid(gic) && ofnode_is_enabled(gic) &&
		ofnode_device_is_compatible(gic, "arm,cortex-a15-gic") &&
		ofnode_read_bool(gic, "interrupt-controller") &&
		ofnode_read_u32_default(gic, "#interrupt-cells", 0) == 3 &&
		reg_is(gic, NV_PA_ARM_PERIPHBASE + 0x1000, 0x1000);
}

static int find_usb1(struct udevice **dev)
{
	ofnode root = ofnode_root(), node = ofnode_path("/usb@7d000000");
	ofnode phy, clocks;
	int ret;

	if (!ofnode_device_is_compatible(root, "xiaomi,mocha") ||
	    !ofnode_device_is_compatible(root, "nvidia,tegra124") ||
	    !ofnode_valid(node) || !ofnode_is_enabled(node) ||
	    !ofnode_device_is_compatible(node, "nvidia,tegra124-ehci") ||
	    !ofnode_device_is_compatible(node, "nvidia,tegra30-ehci") ||
	    !reg_is(node, TEGRA_USB1_BASE, USB1_SIZE) || !usb1_irq_matches(node) ||
	    !string_is(node, "dr_mode", "otg") || !string_is(node, "phy_type", "utmi") ||
	    ofnode_read_bool(node, "nvidia,vbus-gpio") ||
	    ofnode_read_bool(node, "nvidia,phy-reset-gpio"))
		return -ENODEV;
	phy = ofnode_parse_phandle(node, "nvidia,phy", 0);
	clocks = ofnode_path("/clock@60006000");
	if (!ofnode_valid(phy) || !ofnode_is_enabled(phy) ||
	    !ofnode_device_is_compatible(phy, "nvidia,tegra124-usb-phy") ||
	    !reg_is(phy, TEGRA_USB1_BASE, USB1_SIZE) || !string_is(phy, "phy_type", "utmi") ||
	    !ofnode_valid(clocks) || !ofnode_device_is_compatible(clocks, "nvidia,tegra124-car") ||
	    !reg_is(clocks, NV_PA_CLK_RST_BASE, 0x1000) ||
	    !usb1_car_ref(node, "clocks", clocks) || !usb1_car_ref(node, "resets", clocks) ||
	    tegra_get_chip() != CHIPID_TEGRA124)
		return -ENODEV;
	ret = uclass_find_device_by_ofnode(UCLASS_USB, node, dev);
	if (ret)
		return ret;
	if ((*dev)->driver != DM_DRIVER_GET(usb_ehci))
		return -ENODEV;
	return device_active(*dev) ? -EBUSY : 0;
}

static int wait_for_otg(void)
{
	unsigned long start = get_timer(0);
	bool prompted = false;
	int ret;

	for (;;) {
		ret = mocha_usb_power_host_ready();
		if (ret == 1)
			return 0;
		/* ID can be ambiguous while swapping and VBUS takes time to fall. */
		if (ret && ret != -EBUSY && ret != -EAGAIN && ret != -EOPNOTSUPP)
			return ret < 0 ? ret : -EPROTO;
		if (get_timer(start) >= SWAP_MS)
			return -ETIMEDOUT;
		if (!prompted) {
			puts("WINPROBE USB1: swap the PC cable for an OTG adapter and keyboard (15 s)\n");
			if (IS_ENABLED(CONFIG_VIDEO))
				video_sync_all(); /* Only flushes active video devices. */
			prompted = true;
		}
		mdelay(POLL_MS);
	}
}

static bool pllu_configured(void)
{
	const struct clk_pll_info *info = &tegra_pll_info_table[CLOCK_ID_USB];
	u32 base = readl(&car->crc_pll[CLOCK_ID_USB].pll_base);
	u32 m = (base >> info->m_shift) & info->m_mask;
	u32 n = (base >> info->n_shift) & info->n_mask;
	u32 ref_div = (readl(&car->crc_osc_ctrl) >> 26) & 3;
	u32 ref;

	if (base & (PLL_BYPASS_MASK | PLLU_REF_DIS) || ref_div == 3 || !m || !n)
		return false;
	/* In hardware sequencing mode the ENABLE and FO_USB override bits are
	 * ignored. USB1 can wake PLLU during usb_common_init() (K1 TRM 5.7.38).
	 */
	if ((base & PLLU_BASE_OVERRIDE) &&
	    (base & (PLL_ENABLE_MASK | PLLU_FO_USB)) != (PLL_ENABLE_MASK | PLLU_FO_USB))
		return false;
	/* T30_usb_pll has timings for these crystals. Its 16.8, 38.4 and
	 * 48 MHz aliases do not implement the K1 TRM table 67 start times.
	 */
	switch (clock_get_osc_freq()) {
	case CLOCK_OSC_FREQ_12_0:
	case CLOCK_OSC_FREQ_13_0:
	case CLOCK_OSC_FREQ_19_2:
	case CLOCK_OSC_FREQ_26_0:
		break;
	default:
		return false;
	}
	/* Linux clk-tegra-fixed.c: PLL_REF = OSC / 2^OSC_CTRL[27:26].
	 * clk-tegra124.c pllu_p: hardware P=0 divides a 960 MHz VCO by 2.
	 * clock_get_rate(CLOCK_ID_USB) uses generic DIVP and misses both.
	 */
	ref = clock_get_rate(CLOCK_ID_OSC) >> ref_div;
	return !(base & (info->p_mask << info->p_shift)) &&
		(u64)ref * n == 960000000ULL * m;
}

static bool pllu_locked(void)
{
	return readl(&car->crc_pll[CLOCK_ID_USB].pll_base) &
		BIT(tegra_pll_info_table[CLOCK_ID_USB].lock_det);
}

static bool usb1_clock_on(void)
{
	return readl(&car->crc_clk_out_enb[PERIPH_REG(PERIPH_ID_USBD)]) & PERIPH_MASK(PERIPH_ID_USBD);
}

static bool usb1_in_reset(void)
{
	return readl(&car->crc_rst_dev[PERIPH_REG(PERIPH_ID_USBD)]) & PERIPH_MASK(PERIPH_ID_USBD);
}

static bool host_ready(void)
{
	const u32 phy_clocks = USB_CLKEN | USB_PHY_CLK_VALID | UTMIP_PHY_ENB;
	const u32 cap_length = offsetof(struct usb_ctlr, usb_cmd) -
			       offsetof(struct usb_ctlr, cap_length);
	u32 cap, hcc, dcc, mode, hostpc;

	if (!usb1_clock_on() || usb1_in_reset() || !pllu_locked() || !pllu_configured())
		return false;
	/* K1 TRM 19.13.2.1: only the wrapper is accessible with USB_CLKEN low.
	 * A returning EFI loader can have powered down the core or the UTMI PHY.
	 */
	if ((readl(&hc->susp_ctrl) & (phy_clocks | UTMIP_RESET)) != phy_clocks)
		return false;
	cap = readl(&caps->cr_capbase);
	hcc = readl(&caps->cr_hccparams);
	dcc = readl(&hc->dcc_params);
	if (HC_LENGTH(cap) != cap_length || (HC_VERSION(cap) >> 8) != 1 ||
	    HCS_N_PORTS(readl(&caps->cr_hcsparams)) != 1 ||
	    hcc == ~0U || !(hcc & CI_HCCPARAMS_LEN) ||
	    dcc == ~0U || !(dcc & CI_DCCPARAMS_HC))
		return false;
	mode = readl(&hc->usb_mode);
	hostpc = readl(&hc->hostpc1_devlc);
	return (mode & (USBMODE_BE | USBMODE_CM_HC)) == USBMODE_CM_HC &&
		!(hostpc & (PTS_MASK | STS | TEGRA_HOSTPC_PHCD | TEGRA_HOSTPC_ALPD));
}

static int halt_host(void)
{
	u32 cmd = readl(&hc->usb_cmd), status, otg;

	if (cmd & (CMD_RESET | CMD_LRESET))
		return -EBUSY;
	writel(0, &hc->usb_intr);
	writel(0, USB1_EXTINTR);
	otg = readl(&hc->otgsc);
	/* Preserve OTG controls. Acknowledge only sampled W1C events. */
	writel(otg & ~OTGSC_INT_ENABLE, &hc->otgsc);
	writel(cmd & ~EHCI_CMD_ACTIVE, &hc->usb_cmd);
	/* EHCI 2.3.2 / U-Boot HCHALT_TIMEOUT. Never edit a live DMA base. */
	if (readl_poll_timeout(&hc->usb_sts, status,
			       (status & EHCI_STS_STATE) == STS_HALT, 8000))
		return -ETIMEDOUT;
	writel(0, &hc->periodic_list_base);
	writel(0, &hc->async_list_addr);
	writel(status & EHCI_STS_W1C, &hc->usb_sts);
	writel(readl(USB1_EXTSTS) & GENMASK(4, 1), USB1_EXTSTS);
	if ((readl(&hc->usb_cmd) & (EHCI_CMD_ACTIVE | CMD_RESET | CMD_LRESET)) ||
	    (readl(&hc->usb_sts) & EHCI_STS_STATE) != STS_HALT ||
	    readl(&hc->usb_intr) || (readl(USB1_EXTINTR) & USB1_EXT_IRQS) ||
	    (readl(&hc->otgsc) & OTGSC_INT_ENABLE) ||
	    readl(&hc->periodic_list_base) || readl(&hc->async_list_addr))
		return -EIO;
	return 0;
}

void winprobe_usb_release(struct winprobe_usb *usb)
{
	if (!usb)
		return;
	if (usb->controller_owned) {
		/* A returning loader can have reset, suspended or restarted the HC.
		 * CAR reset also stops DMA in device mode or with an invalid PHY.
		 */
		if (host_ready() && halt_host())
			puts("WINPROBE USB1: forcing peripheral reset after halt failure\n");
		reset_set_enable(PERIPH_ID_USBD, 1);
		udelay(2);
		if (!usb1_in_reset()) {
			/* Keep ownership to retry. A gated USBD cannot fetch DMA. */
			clock_set_enable(PERIPH_ID_USBD, 0);
			puts("WINPROBE USB1: peripheral reset could not be confirmed\n");
			if (usb1_clock_on())
				puts("WINPROBE USB1: peripheral clock did not stop\n");
			goto power;
		}
		clrsetbits_le32(&car->crc_utmip_pll_cfg1, UTMIP_CFG1_FIELDS, usb->utmip_pll_cfg1);
		clrsetbits_le32(&car->crc_utmip_pll_cfg2, UTMIP_CFG2_FIELDS, usb->utmip_pll_cfg2);
		reset_set_enable(PERIPH_ID_USBD, usb->reset_was_asserted);
		clock_set_enable(PERIPH_ID_USBD, usb->clock_was_on);
		usb->controller_owned = usb1_clock_on() != usb->clock_was_on ||
			usb1_in_reset() != usb->reset_was_asserted ||
			(readl(&car->crc_utmip_pll_cfg1) & UTMIP_CFG1_FIELDS) != usb->utmip_pll_cfg1 ||
			(readl(&car->crc_utmip_pll_cfg2) & UTMIP_CFG2_FIELDS) != usb->utmip_pll_cfg2;
		if (usb->controller_owned)
			puts("WINPROBE USB1: could not restore CAR state\n");
	}
power:
	mocha_usb_power_release(&usb->power);
}

int winprobe_usb_prepare(struct winprobe_usb *usb)
{
	struct udevice *dev;
	int ret;

	if (!usb)
		return -EINVAL;
	if (usb->controller_owned)
		return -EBUSY;
	ret = find_usb1(&dev);
	if (ret)
		return ret;
	ret = mocha_usb_power_detect_begin(&usb->power);
	if (ret)
		goto fail;
	ret = wait_for_otg();
	if (ret)
		goto fail;
	ret = mocha_usb_power_prepare(&usb->power);
	if (ret)
		goto fail;
	if (device_active(dev) || !pllu_configured()) {
		ret = device_active(dev) ? -EBUSY : -ENOLINK;
		goto fail;
	}
	/* Allocate/decode the driver's own private data, without activating its
	 * USB bus. ehci_register() creates firmware schedules and starts RUN.
	 * usb_common_init() resets USBD, selects host/UTMI and waits for the PHY.
	 * The omitted config_clock() would reprogram the Boot ROM-configured shared PLLU.
	 */
	ret = device_of_to_plat(dev);
	if (ret)
		goto fail;
	usb->clock_was_on = usb1_clock_on();
	usb->reset_was_asserted = usb1_in_reset();
	usb->utmip_pll_cfg1 = readl(&car->crc_utmip_pll_cfg1) & UTMIP_CFG1_FIELDS;
	usb->utmip_pll_cfg2 = readl(&car->crc_utmip_pll_cfg2) & UTMIP_CFG2_FIELDS;
	usb->controller_owned = true;
	ret = usb_common_init(dev_get_priv(dev), USB_INIT_HOST);
	if (ret)
		goto fail;
	if (!host_ready()) {
		ret = -ENODEV;
		goto fail;
	}
	ret = halt_host();
	if (ret)
		goto fail;
	/* These enables reset to zero. The host initializer never arms them.
	 * Leave the mixed control/W1C sensor registers alone on success.
	 */
	if ((readl(&hc->susp_ctrl) & WRAPPER_IRQ_ENABLES) ||
	    (readl(USB1_UTMIP_PMC_WAKEUP0) & UTMIP_LINE_WAKEUP_IE) ||
	    ((readl(&hc->phy_vbus_sensors) | readl(&hc->phy_vbus_wakeup_id)) & SENSOR_IRQS) ||
	    (readl(&hc->port_sc1) & (EHCI_PS_OCA | EHCI_PS_PP)) != EHCI_PS_PP) {
		ret = -EIO;
		goto fail;
	}
	/* ExitBootServices removes ACTIVE_DMA/OS_PREPARE devices in v2025.10.
	 * This bus was never activated; no callbacks, lists or firmware DMA to keep.
	 */
	printf("WINPROBE USB1: EHCI 1.%02x halted, UTMI clock valid, GIC SPI20\n",
	       HC_VERSION(readl(&caps->cr_capbase)) & 0xff);
	return 0;
fail:
	winprobe_usb_release(usb);
	return ret;
}
