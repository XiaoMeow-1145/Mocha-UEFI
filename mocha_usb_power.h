/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef __MOCHA_USB_POWER_H
#define __MOCHA_USB_POWER_H

struct udevice;

/* One zero-initialized instance per experiment. Members are private. */
struct mocha_usb_power {
	struct udevice *usb;
	struct udevice *charger;
	unsigned char id_added;
	unsigned char id_removed;
	unsigned char vbus_added;
	unsigned char power_on_before;
	unsigned char restore_charger;
	unsigned char watchdog_before;
	unsigned char sensing;
};

/* Arm the input comparators for polling. Call release even on a swap timeout. */
int mocha_usb_power_detect_begin(struct mocha_usb_power *state);

/*
 * Read only. Call after detect_begin and before prepare. 1 = grounded ID with
 * VBUS absent, 0 = floating ID (includes the PC cable), <0 = unsafe/unknown
 * role, external supply with grounded ID, unsupported hardware or I/O error.
 * Polling accepts every inherited charger watchdog setting and preserves it.
 */
int mocha_usb_power_host_ready(void);

/*
 * Recheck cable and supply, save/hold the I2C watchdog, then enable and verify
 * boost. Returns 0 or -errno. Keep the passive adapter in place after handoff
 * until VBUS has been switched off. Firmware no longer polls cable ID then.
 */
int mocha_usb_power_prepare(struct mocha_usb_power *state);

/* Verify boost off, restore the watchdog and sensing. Retry after I/O failure. */
void mocha_usb_power_release(struct mocha_usb_power *state);

#endif
