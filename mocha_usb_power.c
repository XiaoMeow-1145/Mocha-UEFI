// SPDX-License-Identifier: GPL-2.0+
/* USB1 power for the explicitly selected Mocha ACPI/USB experiment. */
#include <dm.h>
#include <i2c.h>
#include <log.h>
#include <linux/bitops.h>
#include <linux/delay.h>
#include <linux/errno.h>
#include <power/palmas.h>
#include <power/pmic.h>

#include "mocha_usb_power.h"

/* Linux tegra124-xiaomi-mocha.dts: PWR I2C is distinct from GEN2 I2C. */
#define MOCHA_PMIC_PATH		"/i2c@7000d000/tps65913@58"
#define MOCHA_CHARGER_BUS	"/i2c@7000c400"
#define BQ24192_ADDR		0x6b

/* TPS65913 primary page 0x58. LDOUSB is the always-on USB PHY supply. */
#define LDOUSB_CTRL		0x64
#define LDOUSB_VOLTAGE		0x65
#define LDOUSB_3V3		49	/* 0.85 V + 49 * 0.05 V */

/* Palmas page 0x59. Offsets include the INT (0x10) or USB OTG (0x50) base. */
#define INT3_LINE_STATE		0x1c
#define  VBUS_LINE		BIT(7)
#define VBUS_CTRL_SET		0x54
#define VBUS_CTRL_CLR		0x55
#define ID_CTRL_SET		0x56
#define ID_CTRL_CLR		0x57
#define  ACTIVE_COMP		BIT(2)
#define  ID_SRC_5U		BIT(3)
#define  ID_SRC_16U		BIT(4)
#define  ID_SENSE		(ID_SRC_16U | ACTIVE_COMP)
#define VBUS_INT_SRC		0x58
#define  B_SESS_END		BIT(0)
#define  A_VBUS_VALID		BIT(3)
#define ID_INT_SRC		0x5f
#define  ID_GROUND		BIT(0)
#define  ID_FLOAT		BIT(4)

/* BQ24192, TI SLUSAW5B sections 9.3.1.5 and 9.5.1. */
#define BQ_POWER_ON		0x01
#define  BQ_STROBES		(BIT(7) | BIT(6)) /* REG_RESET and WDT_RESET */
#define  BQ_MODE		(BIT(5) | BIT(4))
#define  BQ_BOOST		BIT(5)
#define  BQ_BOOST_LIMIT		BIT(0)	/* zero selects 500 mA */
#define  BQ_OWNED		(BQ_MODE | BQ_BOOST_LIMIT)
#define BQ_TIMER_CTRL		0x05
#define  BQ_WATCHDOG		(BIT(5) | BIT(4))
#define BQ_STATUS		0x08
#define  BQ_VBUS_STAT		(BIT(7) | BIT(6)) /* 11: boost, 01/10: input */
#define  BQ_POWER_GOOD		BIT(2)
#define BQ_VENDOR		0x0a
#define  BQ_PN_MASK		0x38
#define  BQ_PN_24192		(5 << 3)

static int get_devices(struct mocha_usb_power *state)
{
	struct udevice *pmic, *bus;
	struct palmas_priv *palmas;
	int ret;

	ret = uclass_get_device_by_of_path(UCLASS_PMIC, MOCHA_PMIC_PATH, &pmic);
	if (ret)
		return ret;
	if (!device_is_compatible(pmic, "ti,tps65913"))
		return -ENODEV;
	palmas = dev_get_priv(pmic);
	if (!palmas || !palmas->chip2)
		return -ENODEV;
	state->usb = palmas->chip2;

	ret = uclass_get_device_by_of_path(UCLASS_I2C, MOCHA_CHARGER_BUS, &bus);
	if (ret)
		return ret;
	ret = i2c_get_chip(bus, BQ24192_ADDR, 1, &state->charger);
	if (ret)
		return ret;
	ret = dm_i2c_reg_read(state->charger, BQ_VENDOR);
	if (ret < 0)
		return ret;
	return (ret & BQ_PN_MASK) == BQ_PN_24192 ? 0 : -ENODEV;
}

/* A forced ID pulldown or an active VBUS source/sink invalidates the sample. */
static int check_detectors(struct mocha_usb_power *state)
{
	int val;

	val = dm_i2c_reg_read(state->usb, ID_CTRL_SET);
	if (val < 0)
		return val;
	if (val != ID_SENSE)
		return -EAGAIN;
	val = dm_i2c_reg_read(state->usb, VBUS_CTRL_SET);
	if (val < 0)
		return val;
	return val == ACTIVE_COMP ? 0 : -EAGAIN;
}

/*
 * The Mocha vendor extcon driver uses 16 uA to discriminate the passive ID
 * resistances. Never ground ID in software. SET/CLR aliases are write-one,
 * with readback of the actual setting. Arm no IRQs and acknowledge no events.
 */
int mocha_usb_power_detect_begin(struct mocha_usb_power *state)
{
	int ret, id, vbus;

	if (!state)
		return -EINVAL;
	if (state->restore_charger || state->watchdog_before)
		return -EBUSY;
	if (state->sensing)
		return 0;
	if (state->id_added || state->id_removed || state->vbus_added)
		return -EBUSY;	/* release previously failed */

	ret = get_devices(state);
	if (ret)
		return ret;
	id = dm_i2c_reg_read(state->usb, ID_CTRL_SET);
	if (id < 0)
		return id;
	vbus = dm_i2c_reg_read(state->usb, VBUS_CTRL_SET);
	if (vbus < 0)
		return vbus;
	if ((id & ~(ID_SENSE | ID_SRC_5U)) || (vbus & ~ACTIVE_COMP))
		return -EBUSY;

	/* An I2C error can be reported after a write reached the device. */
	state->id_removed = id & ID_SRC_5U;
	if (state->id_removed) {
		ret = dm_i2c_reg_write(state->usb, ID_CTRL_CLR, state->id_removed);
		if (ret)
			goto fail;
	}
	state->id_added = ID_SENSE & ~id;
	if (state->id_added) {
		ret = dm_i2c_reg_write(state->usb, ID_CTRL_SET, state->id_added);
		if (ret)
			goto fail;
	}
	state->vbus_added = ACTIVE_COMP & ~vbus;
	if (state->vbus_added) {
		ret = dm_i2c_reg_write(state->usb, VBUS_CTRL_SET, state->vbus_added);
		if (ret)
			goto fail;
	}
	/* The vendor's cold-plug settling interval is 300 ms. */
	mdelay(300);
	ret = check_detectors(state);
	if (ret)
		goto fail;
	state->sensing = 1;
	return 0;
fail:
	mocha_usb_power_release(state);
	return ret;
}

static int cable_role(struct mocha_usb_power *state)
{
	int id = dm_i2c_reg_read(state->usb, ID_INT_SRC);

	if (id < 0)
		return id;
	/* This is a debounced one-hot source. A/B/C are accessory chargers. */
	if (id == ID_FLOAT)
		return 0;
	return id == ID_GROUND ? 1 : -EOPNOTSUPP;
}

/* TI SLUSAW5B, fig. 25 and tables 9/13: expiry resets OTG to charge mode.
 * Hold only the I2C watchdog during handoff. Leave the charge safety timer,
 * fast-charge time, termination and other controls at their inherited values.
 */
static int hold_watchdog(struct mocha_usb_power *state)
{
	int ret, timer = dm_i2c_reg_read(state->charger, BQ_TIMER_CTRL);

	if (timer < 0)
		return timer;
	if (!(timer & BQ_WATCHDOG))
		return 0;
	if (timer & BIT(0)) /* reserved; TI requires writing zero */
		return -EOPNOTSUPP;
	state->watchdog_before = timer & BQ_WATCHDOG;
	ret = dm_i2c_reg_write(state->charger, BQ_TIMER_CTRL, timer & ~BQ_WATCHDOG);
	if (ret)
		return ret;
	timer = dm_i2c_reg_read(state->charger, BQ_TIMER_CTRL);
	if (timer < 0)
		return timer;
	return (timer & BQ_WATCHDOG) ? -EIO : 0;
}

static int host_sample(struct mocha_usb_power *state, int *power_on)
{
	int ret, vbus, line, status;

	ret = check_detectors(state);
	if (ret)
		return ret;
	ret = cable_role(state);
	if (ret != 1)
		return ret;

	*power_on = dm_i2c_reg_read(state->charger, BQ_POWER_ON);
	if (*power_on < 0)
		return *power_on;
	if (*power_on & (BQ_STROBES | BQ_BOOST))
		return -EBUSY;
	line = dm_i2c_reg_read(state->usb, INT3_LINE_STATE);
	if (line < 0)
		return line;
	if (line & VBUS_LINE)
		return -EBUSY;
	vbus = dm_i2c_reg_read(state->usb, VBUS_INT_SRC);
	if (vbus < 0)
		return vbus;
	/* B_SESS_END alone positively identifies a discharged connector. */
	if (vbus != B_SESS_END)
		return -EBUSY;
	status = dm_i2c_reg_read(state->charger, BQ_STATUS);
	if (status < 0)
		return status;
	if (status & (BQ_VBUS_STAT | BQ_POWER_GOOD))
		return -EBUSY;
	return 1;
}

int mocha_usb_power_host_ready(void)
{
	struct mocha_usb_power state = {};
	int ret, power_on;

	ret = get_devices(&state);
	if (ret)
		return ret;
	return host_sample(&state, &power_on);
}

/*
 * Both board trees mark LDOUSB 3.3 V always-on/boot-on. U-Boot regulator
 * probing auto-programs such rails and forbids disabling them. Use the PMIC
 * interface to check its live status and selector without owning the rail.
 */
static int check_phy_supply(void)
{
	struct udevice *pmic;
	int ret;

	ret = uclass_get_device_by_of_path(UCLASS_PMIC, MOCHA_PMIC_PATH, &pmic);
	if (ret)
		return ret;
	ret = pmic_reg_read(pmic, LDOUSB_CTRL);
	if (ret < 0)
		return ret;
	if (!(ret & PALMAS_LDO_STATUS_MASK))
		return -ENODEV;
	ret = pmic_reg_read(pmic, LDOUSB_VOLTAGE);
	if (ret < 0)
		return ret;
	return (ret & PALMAS_LDO_VOLT_MASK) == LDOUSB_3V3 ? 0 : -ERANGE;
}

static int wait_for_boost(struct mocha_usb_power *state)
{
	int i, role, status, vbus, config;

	/* TI specifies 220 ms startup. Keep watching for a cable/input change. */
	for (i = 0; i < 30; i++) {
		mdelay(10);
		role = cable_role(state);
		if (role != 1)
			return role < 0 ? role : -ENODEV;
		status = dm_i2c_reg_read(state->charger, BQ_STATUS);
		if (status < 0)
			return status;
		if (status & BQ_POWER_GOOD)
			return -EBUSY;
		status &= BQ_VBUS_STAT;
		if (status && status != BQ_VBUS_STAT)
			return -EBUSY;
		if (status != BQ_VBUS_STAT)
			continue;
		vbus = dm_i2c_reg_read(state->usb, VBUS_INT_SRC);
		if (vbus < 0)
			return vbus;
		if ((vbus & (A_VBUS_VALID | B_SESS_END)) != A_VBUS_VALID)
			continue;
		config = dm_i2c_reg_read(state->charger, BQ_POWER_ON);
		if (config < 0)
			return config;
		if ((config & BQ_OWNED) != BQ_BOOST)
			return -EIO;
		config = dm_i2c_reg_read(state->charger, BQ_TIMER_CTRL);
		if (config < 0)
			return config;
		return (config & BQ_WATCHDOG) ? -EIO : 0;
	}
	return -ETIMEDOUT;
}

int mocha_usb_power_prepare(struct mocha_usb_power *state)
{
	int ret, power_on;

	ret = mocha_usb_power_detect_begin(state);
	if (ret)
		goto fail;
	ret = host_sample(state, &power_on);
	if (ret != 1)
		goto fail;
	ret = check_phy_supply();
	if (ret)
		goto fail;
	mdelay(30);
	ret = host_sample(state, &power_on);
	if (ret != 1)
		goto fail;

	ret = hold_watchdog(state);
	if (ret)
		goto fail;
	/* Re-sample after any REG05 write, immediately before enabling boost. */
	ret = host_sample(state, &power_on);
	if (ret != 1)
		goto fail;
	state->power_on_before = power_on;
	state->restore_charger = 1;
	/* 10 = OTG, BOOST_LIM = 0 (500 mA). Preserve SYS_MIN. */
	ret = dm_i2c_reg_write(state->charger, BQ_POWER_ON,
			       (power_on & ~(BQ_STROBES | BQ_OWNED)) | BQ_BOOST);
	if (ret)
		goto fail;
	ret = wait_for_boost(state);
	if (!ret)
		return 0;
fail:
	mocha_usb_power_release(state);
	return ret ? ret : -ENODEV;
}

/* External USB/adapter power may be present after a cable swap. Only the
 * charger reporting its own boost mode prevents confirmation of switch-off.
 */
static int check_boost_off(struct udevice *charger)
{
	int status = dm_i2c_reg_read(charger, BQ_STATUS);

	if (status < 0)
		return status;
	return (status & BQ_VBUS_STAT) == BQ_VBUS_STAT ? -EBUSY : 0;
}

static int restore_charger(struct mocha_usb_power *state, bool last_attempt)
{
	int config = dm_i2c_reg_read(state->charger, BQ_POWER_ON);

	/* Prefer a fresh RMW even after transient errors. If all reads fail, a
	 * final write of the saved non-OTG mode can still turn the output off.
	 */
	if (config < 0) {
		if (!last_attempt)
			return config;
		config = state->power_on_before;
	} else if (!((config ^ state->power_on_before) & BQ_OWNED)) {
		return check_boost_off(state->charger);
	}
	config &= ~(BQ_OWNED | BQ_STROBES);
	config |= state->power_on_before & BQ_OWNED;
	dm_i2c_reg_write(state->charger, BQ_POWER_ON, config);
	/* A failed ACK is ambiguous. Always verify the actual control bits. */
	config = dm_i2c_reg_read(state->charger, BQ_POWER_ON);
	if (config < 0)
		return config;
	if ((config ^ state->power_on_before) & BQ_OWNED)
		return -EIO;
	return check_boost_off(state->charger);
}

static int restore_watchdog(struct mocha_usb_power *state)
{
	int timer, config = dm_i2c_reg_read(state->charger, BQ_POWER_ON);

	/* Do not change the timeout until non-OTG mode is independently confirmed. */
	if (config < 0)
		return config;
	if (config & (BQ_BOOST | BQ_STROBES))
		return -EBUSY;
	config = check_boost_off(state->charger);
	if (config)
		return config;
	timer = dm_i2c_reg_read(state->charger, BQ_TIMER_CTRL);
	if (timer < 0)
		return timer;
	if ((timer & BQ_WATCHDOG) == state->watchdog_before)
		return 0;
	if (timer & BIT(0))
		return -EOPNOTSUPP;
	dm_i2c_reg_write(state->charger, BQ_TIMER_CTRL,
			 (timer & ~BQ_WATCHDOG) | state->watchdog_before);
	timer = dm_i2c_reg_read(state->charger, BQ_TIMER_CTRL);
	if (timer < 0)
		return timer;
	return (timer & BQ_WATCHDOG) == state->watchdog_before ? 0 : -EIO;
}

static void restore_bits(struct udevice *usb, int set, int alias,
			 unsigned char *bits)
{
	int val;

	if (!*bits)
		return;
	dm_i2c_reg_write(usb, alias, *bits);
	val = dm_i2c_reg_read(usb, set);
	if (val >= 0 && (val & *bits) == (alias == set ? *bits : 0))
		*bits = 0;
}

void mocha_usb_power_release(struct mocha_usb_power *state)
{
	int i;

	if (!state)
		return;
	state->sensing = 0;
	for (i = 0; state->restore_charger && i < 3; i++) {
		if (i)
			mdelay(10);
		if (!restore_charger(state, i == 2))
			state->restore_charger = 0;
	}
	if (state->restore_charger)
		log_err("Mocha USB: could not confirm charger boost disabled\n");
	if (!state->restore_charger) {
		for (i = 0; state->watchdog_before && i < 3; i++) {
			if (!restore_watchdog(state))
				state->watchdog_before = 0;
		}
	}
	if (state->watchdog_before)
		log_err("Mocha USB: charger watchdog restoration pending\n");

	for (i = 0; i < 3; i++) {
		restore_bits(state->usb, VBUS_CTRL_SET, VBUS_CTRL_CLR, &state->vbus_added);
		restore_bits(state->usb, ID_CTRL_SET, ID_CTRL_CLR, &state->id_added);
		if (!state->id_added)
			restore_bits(state->usb, ID_CTRL_SET, ID_CTRL_SET, &state->id_removed);
	}
	if (state->id_added || state->id_removed || state->vbus_added)
		log_err("Mocha USB: could not restore cable sensing\n");
}
