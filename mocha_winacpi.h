/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef MOCHA_WINACPI_H
#define MOCHA_WINACPI_H

#include <efi.h>

struct winprobe_acpi {
	u64 tables;
	u64 parking;
};

efi_status_t winprobe_install_acpi(struct winprobe_acpi *acpi,
				  struct efi_event **timer_event, bool usb_ready);
efi_status_t winprobe_remove_acpi(const struct winprobe_acpi *acpi);

#endif
