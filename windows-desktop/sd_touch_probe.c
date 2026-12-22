// SPDX-License-Identifier: GPL-2.0+
/* Bounded, pre-Windows observation on the external SD boot path. */
#include <efi_loader.h>
#include <stdio.h>
#include <video.h>
#include <asm/unaligned.h>
#include <linux/delay.h>
#include "mocha_winacpi.h"
#include "mocha_touch.h"
#include "mocha_touch_hw.h"
#include "mocha_touch_platform.h"

static const efi_guid_t guid = MOCHA_TOUCH_GUID;
#define TOUCH_ATTRS (EFI_VARIABLE_BOOTSERVICE_ACCESS | EFI_VARIABLE_RUNTIME_ACCESS)

static efi_status_t get(u16 *name, u32 *attrs, efi_uintn_t *size, void *data)
{
	return EFI_CALL(systab.runtime->get_variable(name, &guid, attrs, size, data));
}

static bool valid_sample(const u8 *s, u8 source)
{
	u16 mx = get_unaligned_le16(s + 16), my = get_unaligned_le16(s + 18);

	return !memcmp(s, "MTCH", 4) && s[4] == 1 && s[5] == MOCHA_TOUCH_WIRE_SIZE &&
		s[6] == source && (s[7] == 1 || s[7] == 3) && mx && mx <= my &&
		get_unaligned_le16(s + 12) <= mx && get_unaligned_le16(s + 14) <= my &&
		!get_unaligned_le32(s + 20);
}

static void observe(void)
{
	u8 diag[MOCHA_TOUCH_DIAG_SIZE], state[MOCHA_TOUCH_WIRE_SIZE], source;
	efi_uintn_t len = sizeof(diag);
	u32 attrs = 0, seq = 0;
	efi_status_t ret;
	unsigned int i;
	bool have_seq = false, pressed = false;

	ret = get(u"MochaTouchDiag", &attrs, &len, diag);
	if (ret != EFI_SUCCESS || len != sizeof(diag) || attrs != TOUCH_ATTRS ||
	    memcmp(diag, "MTDG", 4) || diag[4] != 1 || diag[5] != sizeof(diag) ||
	    get_unaligned_le32(diag + 12)) {
		printf("SD touch MTDG read EFI=%08lx size=%lu attrs=%x\n", (unsigned long)ret, (unsigned long)len, attrs);
		goto done;
	}
	printf("SD touch MTDG status=%u stage=%u errno=%d\n", diag[6], diag[7],
	       (s32)get_unaligned_le32(diag + 8));
	len = 0;
	attrs = 0;
	ret = get(u"MochaTouchState", &attrs, &len, NULL);
	printf("SD touch MTCH size query EFI=%08lx size=%lu attrs=%x\n", (unsigned long)ret, (unsigned long)len, attrs);
	if (diag[6] != 3 || diag[7] != MT_BOOT_SEALED || get_unaligned_le32(diag + 8) ||
	    ret != EFI_BUFFER_TOO_SMALL || len != sizeof(state) || attrs != TOUCH_ATTRS)
		goto done;
	if (mocha_touch_hw.sealed_addr == MT_ADDR_RMI)
		source = 1;
	else if (mocha_touch_hw.sealed_addr == MT_ADDR_MXT)
		source = 2;
	else
		goto done;
	printf("SD touch %s I2C4 addr=0x%02x. Touch and release within 4 seconds.\n",
	       source == 1 ? "Synaptics RMI4" : "Atmel maXTouch", mocha_touch_hw.sealed_addr);
	video_sync_all();
	for (i = 0; i < 80; ++i) {
		u32 current;

		attrs = 0;
		len = sizeof(state);
		ret = get(u"MochaTouchState", &attrs, &len, state);
		if (ret != EFI_NOT_READY) {
			if (ret != EFI_SUCCESS || attrs != TOUCH_ATTRS || len != sizeof(state) ||
			    !valid_sample(state, source)) {
				printf("SD touch sample rejected EFI=%08lx\n", (unsigned long)ret);
				goto done;
			}
			current = get_unaligned_le32(state + 8);
			if ((!have_seq || current != seq) && pressed != !!(state[7] & 2)) {
				pressed = !pressed;
				printf("SD touch %s seq=%u x=%u y=%u max=%u,%u\n", pressed ? "DOWN" : "UP",
				       current, get_unaligned_le16(state + 12), get_unaligned_le16(state + 14),
				       get_unaligned_le16(state + 16), get_unaligned_le16(state + 18));
				video_sync_all();
				if (!pressed)
					goto done;
			}
			seq = current;
			have_seq = true;
		}
		mdelay(50);
	}
	puts("SD touch sample window ended\n");
done:
	video_sync_all();
}

efi_status_t __real_winprobe_install_acpi(struct winprobe_acpi *, struct efi_event **, bool);
efi_status_t __wrap_winprobe_install_acpi(struct winprobe_acpi *, struct efi_event **, bool);
efi_status_t __wrap_winprobe_install_acpi(struct winprobe_acpi *acpi, struct efi_event **timer, bool usb_ready)
{
	efi_status_t ret = __real_winprobe_install_acpi(acpi, timer, usb_ready);

	if (ret == EFI_SUCCESS)
		observe();
	return ret;
}
