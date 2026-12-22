/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef __MOCHA_WINUSB_H
#define __MOCHA_WINUSB_H

#include <stdbool.h>
#include <linux/types.h>
#include "mocha_usb_power.h"

/* Zero-initialize once per invocation. Fields are private to the handoff. */
struct winprobe_usb {
	struct mocha_usb_power power;
	u32 utmip_pll_cfg1, utmip_pll_cfg2;
	bool controller_owned;
	bool clock_was_on;
	bool reset_was_asserted;
};

/* Only zero permits advertising USB1. Keep the state live across StartImage. */
int winprobe_usb_prepare(struct winprobe_usb *usb);
/* Call on an EFI return or abort, never from the ExitBootServices path. */
void winprobe_usb_release(struct winprobe_usb *usb);

#endif
