/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef MOCHA_TOUCH_HW_H
#define MOCHA_TOUCH_HW_H

/* Register layout from Xiaomi's T124 i2c-tegra.c. Runtime accesses only
 * 0x00..0x6f, using independently translated static slots for all three IPs.
 */
#define MT_I2C_PHYS		0x7000c700UL
#define MT_CAR_PHYS		0x60006358UL /* RST_DEVICES_V, bit 103-96 */
#define MT_GPIO_PHYS		0x6000d434UL /* bank 4 port 1 GPIO_IN, bit 7 */
#define MT_CAR_RESET		0x00
#define MT_CAR_ENABLE		0x08
#define MT_CAR_SOURCE		0x6c
#define MT_CAR_BIT		(1U << 7)
#define MT_CLK_SOURCE_MASK	0xe000ffffU /* T124 I2C4: PLLP selector [31:29] = 0, DIV_U16 */
#define MT_CONFIG		0x00
#define MT_STATUS		0x1c
#define MT_SLAVE_CONFIG		0x20
#define MT_SLAVE_ADDR1		0x2c
#define MT_SLAVE_ADDR2		0x30
#define MT_TX_FIFO		0x50
#define MT_RX_FIFO		0x54
#define MT_PACKET_STATUS	0x58
#define MT_FIFO_CTRL		0x5c
#define MT_FIFO_STATUS		0x60
#define MT_INT_MASK		0x64
#define MT_INT_STATUS		0x68
#define MT_CLK_DIV		0x6c
#define MT_CONFIG_LOAD		0x8c
#define MT_PACKET_CONFIG	0x2c00U /* debounce=2, new FSM, packet mode */
#define MT_FAST_DIV		0x00190002U /* Tegra124 std/fast=25 and HS=2 */
#define MT_PACKET_MODE		(1U << 10)
#define MT_BUS_BUSY		(1U << 8) /* normal-mode STATUS only */
#define MT_PACKET_BUSY		(1U << 0) /* PACKET_TRANSFER_STATUS.CONTROLLER_BUSY */
#define MT_PACKET_COMPLETE	(1U << 24)
#define MT_PACKET_ID_MASK	(0xffU << 16)
#define MT_FIFO_EMPTY		0x80U /* TX vacant=8, RX occupied=0 */
#define MT_INT_NAK		(1U << 3)
#define MT_INT_ERROR		0x3cU /* TX overflow, RX underflow, NAK, arbitration */
#define MT_INT_ALL_DONE		(1U << 6)
#define MT_INT_PACKET_DONE	(1U << 7)
#define MT_INT_CLEAR		0xfcU /* packet/all completion and transfer errors */
#define MT_READ			(1U << 19)
#define MT_PACKET_IE		(1U << 17)
#define MT_REPEAT_START		(1U << 16)
#define MT_ADDR_RMI		0x20U
#define MT_ADDR_MXT		0x4aU
#define MT_MAX_READ		80U

struct mt_runtime {
	void *i2c, *car, *gpio;
	unsigned source, timeout_ticks;
	unsigned char sealed_addr, offline;
	/* Boot-validated RMI layout. No pointers into boot memory. */
	unsigned short rmi_f01_ctrl, rmi_f12_ctrl28;
	unsigned char rmi_irq_mask[8], rmi_irq_bytes, rmi_budget;
	/* Boot glue keeps the final IRQ observed before the W1C acknowledgement. */
	unsigned char wire_queued;
	unsigned wire_irq;
};
extern struct mt_runtime mocha_touch_hw;
/* Private calls shared between the boot and runtime objects. */
int mt_clock_live(void);
struct mt_packet_state {
	unsigned packet, fifo;
};
int mt_idle_state(struct mt_packet_state *state);
int mt_idle(void);
int mt_transfer(unsigned char addr, const unsigned char *w, unsigned nw,
		unsigned char *r, unsigned nr, int boot);
#endif
