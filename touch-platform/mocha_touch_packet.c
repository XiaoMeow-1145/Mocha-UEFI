// SPDX-License-Identifier: GPL-2.0+
/* Polling I2C4 for the Mocha EFI touch decoder. All code reachable after
 * ExitBootServices and all three relocatable pointer slots live at runtime.
 * Boot-only rail, reset, pinmux and bus recovery reside in the other object.
 */
#include "mocha_touch_platform.h"
#include "mocha_touch_hw.h"

#ifdef MOCHA_TOUCH_HOST_TEST
#include "test_io.h"
#else
#include <efi_loader.h>
#include <asm/io.h>
#include <linux/errno.h>

static __efi_runtime inline unsigned mt_ticks(void)
{
	unsigned low, high;

	/* ARMv7 architected virtual counter. Unsigned low-word elapsed time is
	 * wrap-safe for this 10 ms deadline. The boot path checks CNTFRQ. */
	asm volatile("isb\n\tmrrc p15, 1, %0, %1, c14" : "=r"(low), "=r"(high) :: "memory");
	return low;
}

static __efi_runtime inline unsigned mt_read(void *base, unsigned offset)
{
	return readl((unsigned char *)base + offset);
}

static __efi_runtime inline void mt_write(void *base, unsigned offset, unsigned value)
{
	writel(value, (unsigned char *)base + offset);
}
#endif

__efi_runtime_data struct mt_runtime mocha_touch_hw;

int __efi_runtime mt_clock_live(void)
{
	struct mt_runtime *hw = &mocha_touch_hw;

	return hw->car && (mt_read(hw->car, MT_CAR_ENABLE) & MT_CAR_BIT) &&
	       !(mt_read(hw->car, MT_CAR_RESET) & MT_CAR_BIT) &&
	       (mt_read(hw->car, MT_CAR_SOURCE) & MT_CLK_SOURCE_MASK) == hw->source;
}

int __efi_runtime mt_idle_state(struct mt_packet_state *state)
{
	void *i2c = mocha_touch_hw.i2c;

	/* Reading a gated Tegra peripheral can hang the CPU. Read CAR first. */
	if (!i2c || !mt_clock_live())
		return -ENODEV;
	if (mt_read(i2c, MT_CONFIG) != MT_PACKET_CONFIG ||
	    mt_read(i2c, MT_CLK_DIV) != MT_FAST_DIV || mt_read(i2c, MT_INT_MASK))
		return -EIO;
	/* This controller is exclusively ours. K1 TRM 33.5.19 gives
	 * CONTROLLER_BUSY a reset value of X. A drained FIFO can accept the
	 * first header. Subsequent headers follow our own completed exchange. */
	state->packet = mt_read(i2c, MT_PACKET_STATUS);
	state->fifo = mt_read(i2c, MT_FIFO_STATUS);
	if ((state->fifo & 0xffU) != MT_FIFO_EMPTY)
		return -EBUSY;
	return 0;
}

int __efi_runtime mt_idle(void)
{
	struct mt_packet_state state;

	return mt_idle_state(&state);
}

/* Internal driver contract. Only boot discovery and the compiled decoder can
 * supply these arguments. GetVariable callers control none of them. */
static __efi_runtime int permitted(unsigned char addr, const unsigned char *w,
				   unsigned nw, unsigned char *r, unsigned nr, int boot)
{
	if (nr > MT_MAX_READ || (!nr && !nw) || (nr && !r) || (nw && !w))
		return 0;
	if (addr == MT_ADDR_RMI) {
		if (nr)
			return nw == 1 && w[0] != 0xff;
		/* Setup writes target controls identified by the boot decoder. */
		return nw == 2 && (w[0] == 0xff || boot);
	}
	if (addr == MT_ADDR_MXT) {
		if (nr)
			return nw == 0 || nw == 2;
		if (!boot) return 0;
		/* The boot decoder writes one byte at a time to the discovered T7. */
		if (nw == 3) return (w[0] | w[1]) && w[2];
		if ((nw != 10 && nw != 11) || !(w[0] | w[1]) || w[3] || w[4] != 6)
			return 0;
		if (nw == 11)
			return w[2] == 9 && w[5] == 0x51 && w[6] == 3 && !w[7] &&
			       (w[8] | w[9]) && w[10];
		if (w[2] == 8 && w[5] == 0x51 && w[6] == 2)
			return w[7] && w[7] <= 59;
		return w[2] == 4 && w[5] == 0x88 &&
		       !(w[6] | w[7] | w[8] | w[9]);
	}
	return 0;
}

static __efi_runtime void queue_header(void *i2c, unsigned id, unsigned n,
				       unsigned io_header)
{
	/* I2C4 is OEM linux adapter/cont_id 3. Packet ID distinguishes the
	 * register-pointer write from its immediately following read. */
	mt_write(i2c, MT_TX_FIFO, (id << 16) | 0x3010U);
	mt_write(i2c, MT_TX_FIFO, n - 1);
	mt_write(i2c, MT_TX_FIFO, io_header);
}

/* Xiaomi uses ALL for a preloaded write/read pair. If only a per-packet
 * IRQ arrives, require the controller to identify our completed second
 * packet before letting the next operation reuse the FIFO. */
static int __efi_runtime transfer_complete(void *i2c, unsigned irq, int combined)
{
	unsigned packet;

	if (irq & MT_INT_ALL_DONE)
		return 1;
	if (!(irq & MT_INT_PACKET_DONE))
		return 0;
	if (!combined)
		return 1;
	packet = mt_read(i2c, MT_PACKET_STATUS);
	return (packet & (MT_PACKET_COMPLETE | MT_PACKET_ID_MASK)) ==
	       (MT_PACKET_COMPLETE | (2U << 16));
}

static int __efi_runtime wire_transfer(unsigned char addr, const unsigned char *w,
				      unsigned nw, unsigned char *r, unsigned nr)
{
	struct mt_runtime *hw = &mocha_touch_hw;
	void *i2c = hw->i2c;
	unsigned wire_addr = (unsigned)addr << 1;
	unsigned begin, spins, irq, bytes = 0;
	int ret;

	hw->wire_queued = 0;
	hw->wire_irq = 0;
	ret = mt_idle();
	if (ret)
		return ret;
	/* One deadline for the whole exchange. Combined transfers preload both
	 * packets (max 7 TX words of 8); only the last asks for completion. */
	begin = mt_ticks();
	mt_write(i2c, MT_INT_STATUS, MT_INT_CLEAR);
	irq = mt_read(i2c, MT_INT_STATUS);
	if (irq & MT_INT_CLEAR) {
		hw->wire_irq = irq;
		return -EIO; /* A stale terminal event cannot confirm our packet. */
	}
	if (nw) {
		unsigned i, j;

		queue_header(i2c, 1, nw, wire_addr | (nr ? MT_REPEAT_START : MT_PACKET_IE));
		for (i = 0; i < nw; i += 4) {
			unsigned word = 0;

			for (j = 0; j < 4 && i + j < nw; j++)
				word |= (unsigned)w[i + j] << (8 * j);
			mt_write(i2c, MT_TX_FIFO, word);
		}
	}
	if (nr)
		queue_header(i2c, nw ? 2 : 1, nr, wire_addr | MT_READ | MT_PACKET_IE);

	hw->wire_queued = 1;
	for (spins = 0; spins < 100000; spins++) {
		unsigned words, fifo;

		irq = mt_read(i2c, MT_INT_STATUS);
		fifo = mt_read(i2c, MT_FIFO_STATUS);
		words = fifo & 15U;
		if (irq & MT_INT_ERROR) {
			hw->wire_irq = irq;
			return (irq & MT_INT_ERROR) == MT_INT_NAK ? -ENXIO : -EIO;
		}
		/* Never pop from an empty FIFO or accept surplus bytes. */
		if (words > 8 || words > (nr - bytes + 3) / 4) {
			hw->wire_irq = irq;
			return -EIO;
		}
		while (words--) {
			unsigned i, word = mt_read(i2c, MT_RX_FIFO);

			for (i = 0; i < 4 && bytes < nr; i++, word >>= 8)
				r[bytes++] = (unsigned char)word;
		}
		if (bytes == nr && transfer_complete(i2c, irq, nw && nr) &&
		    (mt_read(i2c, MT_FIFO_STATUS) & 0xffU) == MT_FIFO_EMPTY) {
			hw->wire_irq = irq;
			mt_write(i2c, MT_INT_STATUS, MT_INT_CLEAR);
			return 0;
		}
		if (mt_ticks() - begin >= hw->timeout_ticks)
			break;
	}
	hw->wire_irq = irq;
	return -ETIMEDOUT;
}

int __efi_runtime mt_transfer(unsigned char addr, const unsigned char *w,
			     unsigned nw, unsigned char *r, unsigned nr, int boot)
{
	if ((boot && mocha_touch_hw.sealed_addr) || !permitted(addr, w, nw, r, nr, boot))
		return -EINVAL;
	return wire_transfer(addr, w, nw, r, nr);
}

int mocha_touch_boot_rmi_controls(unsigned short f01_ctrl, unsigned short f12_ctrl28,
				 const unsigned char *irq_mask, unsigned int irq_bytes)
{
	struct mt_runtime *hw = &mocha_touch_hw;
	unsigned int i, any = 0;

	if (hw->sealed_addr || hw->offline || hw->rmi_irq_bytes || !irq_mask ||
	    !irq_bytes || irq_bytes > sizeof(hw->rmi_irq_mask) || f01_ctrl >= 0xa00 ||
	    (f01_ctrl & 0xff) + irq_bytes >= 0xff || f12_ctrl28 >= 0xa00 ||
	    (f12_ctrl28 & 0xff) == 0xff || (f12_ctrl28 && f12_ctrl28 >= f01_ctrl &&
					   f12_ctrl28 <= f01_ctrl + irq_bytes))
		return -EINVAL;
	for (i = 0; i < irq_bytes; ++i)
		any |= irq_mask[i];
	if (!any)
		return -EINVAL;
	hw->rmi_f01_ctrl = f01_ctrl;
	hw->rmi_f12_ctrl28 = f12_ctrl28;
	for (i = 0; i < irq_bytes; ++i)
		hw->rmi_irq_mask[i] = irq_mask[i];
	hw->rmi_irq_bytes = irq_bytes;
	hw->rmi_budget = 2; /* Absolute cap per boot, including repeated resets. */
	return 0;
}

/* Called with a full boot-validated register address under the EFI poll lock.
 * Select its page even if the preceding status read was on a different one. */
static int __efi_runtime restore_rmi_byte(unsigned short reg, unsigned char mask,
					 unsigned char value, int force)
{
	unsigned char page[] = { 0xff, reg >> 8 }, command[] = { reg, 0 }, current;
	int ret;

	ret = wire_transfer(MT_ADDR_RMI, page, 2, 0, 0);
	if (ret) return ret;
	ret = wire_transfer(MT_ADDR_RMI, command, 1, &current, 1);
	if (ret || (!force && (current & mask) == value)) return ret;
	command[1] = (current & ~mask) | value;
	ret = wire_transfer(MT_ADDR_RMI, command, 2, 0, 0);
	if (ret) return ret;
	ret = wire_transfer(MT_ADDR_RMI, command, 1, &current, 1);
	if (ret) return ret;
	return (current & mask) == value ? 0 : -EIO;
}

int __efi_runtime mocha_touch_rmi_recover(void)
{
	struct mt_runtime *hw = &mocha_touch_hw;
	unsigned int i;
	int ret = 0;

	if (hw->offline || hw->sealed_addr != MT_ADDR_RMI || !hw->rmi_budget)
		return -ENODEV;
	--hw->rmi_budget;
	if (hw->rmi_f12_ctrl28)
		ret = restore_rmi_byte(hw->rmi_f12_ctrl28, 0xff, 0xff, 0);
	for (i = 0; !ret && i < hw->rmi_irq_bytes; ++i) {
		unsigned char mask = hw->rmi_irq_mask[i];
		if (mask) ret = restore_rmi_byte(hw->rmi_f01_ctrl + 1 + i, mask, mask, 0);
	}
	/* An explicit CONFIGURED write acknowledges even a reset with a retained control byte. */
	if (!ret) ret = restore_rmi_byte(hw->rmi_f01_ctrl, 0x83, 0x80, 1);
	if (ret) hw->offline = 1;
	return ret;
}

int __efi_runtime mocha_touch_xfer(void *ctx, unsigned char addr7,
				  const unsigned char *w, unsigned nw,
				  unsigned char *r, unsigned nr)
{
	struct mt_runtime *hw = &mocha_touch_hw;
	int ret;

	if (ctx || hw->offline || !hw->sealed_addr || addr7 != hw->sealed_addr)
		return -ENODEV;
	ret = mt_transfer(addr7, w, nw, r, nr, 0);
	if (ret)
		hw->offline = 1;
	return ret;
}

int __efi_runtime mocha_touch_irq(void)
{
	struct mt_runtime *hw = &mocha_touch_hw;

	if (hw->offline || !hw->sealed_addr || !hw->gpio)
		return -ENODEV;
	if (!mt_clock_live()) {
		hw->offline = 1;
		return -ENODEV;
	}
	return !(mt_read(hw->gpio, 0) & (1U << 7));
}
