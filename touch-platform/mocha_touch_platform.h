/* SPDX-License-Identifier: GPL-2.0+ */
#ifndef MOCHA_TOUCH_PLATFORM_H
#define MOCHA_TOUCH_PLATFORM_H

/* Boot-only snapshot for EFI diagnostics. Values are part of the diagnostic
 * wire ABI. An abort does not overwrite the terminal stage. */
enum mt_boot_stage {
	MT_BOOT_NOT_STARTED = 0,
	MT_BOOT_TREE = 1,
	MT_BOOT_PIN_OWNER = 2,
	MT_BOOT_IRQ_PIN = 3,
	MT_BOOT_RESET_PIN = 4,
	MT_BOOT_PMIC = 5,
	MT_BOOT_UPSTREAM = 6,
	MT_BOOT_LDO = 7,
	MT_BOOT_RELEASE = 8,
	MT_BOOT_CLOCK = 9,
	MT_BOOT_CONTROLLER = 10,
	MT_BOOT_MAP_CAR = 11,
	MT_BOOT_MAP_GPIO = 12,
	MT_BOOT_MAP_I2C = 13,
	MT_BOOT_DISCOVERY = 14,
	MT_BOOT_XFER_FAULT = 15,
	MT_BOOT_SEAL = 16,
	MT_BOOT_SEALED = 17,
	MT_BOOT_FIFO_FLUSH = 18,
	MT_BOOT_CONFIG_LOAD = 19,
	MT_BOOT_PACKET_BUSY = 20, /* legacy post-reset BUSY check, used in r5 */
	MT_BOOT_TX_FIFO = 21,
	MT_BOOT_RX_FIFO = 22,
	MT_BOOT_BOTH_FIFOS = 23,
	MT_BOOT_PACKET_CONFIG = 24,
};
unsigned int mocha_touch_platform_stage(void);
/* Nonzero for a terminal decoder-time transport/recovery or seal fault. */
int mocha_touch_platform_fault(void);

/* Boot-only register samples copied by EFI while boot memory is valid.
 * GPIO_IN is sampled in SFIO mode: PV4 (bit 4) SCL, PV5 (bit 5) SDA. */
#define MT_TRACE_BEFORE      (1U << 0)
#define MT_TRACE_AFTER       (1U << 1)
#define MT_TRACE_QUEUED      (1U << 2)
#define MT_TRACE_HARD_ERROR  (1U << 3)
#define MT_TRACE_SAW_NAK     (1U << 4)
#define MT_TRACE_SAW_SUCCESS (1U << 5)
struct mt_i2c_trace {
	unsigned flags, address, result;
	unsigned before_packet, before_fifo, before_lines, before_irq;
	unsigned after_packet, after_fifo, after_lines, after_irq;
};
void mocha_touch_platform_i2c_trace(struct mt_i2c_trace *out);

/* Private firmware / decoder ABI. ctx is unused and should be NULL. */
int mocha_touch_platform_init(void);
void mocha_touch_boot_delay_ms(unsigned int ms);
int mocha_touch_boot_xfer(void *ctx, unsigned char addr7,
			  const unsigned char *write_data, unsigned write_len,
			  unsigned char *read_data, unsigned read_len);
/* Call only after boot discovery proved exactly one supported chip. */
int mocha_touch_platform_seal(unsigned char addr7);
void mocha_touch_platform_abort(void);
/* Register a unique RMI endpoint's verified controls before sealing it. */
int mocha_touch_boot_rmi_controls(unsigned short f01_ctrl, unsigned short f12_ctrl28,
				 const unsigned char *irq_mask, unsigned int irq_bytes);
/* Serialized by the polling entry point. The endpoint and every writable bit
 * come exclusively from the successful boot probe. */
int mocha_touch_rmi_recover(void);

/* Statically call from the EFI runtime decoder. The EFI entry point serializes
 * an entire poll, including page selection and report reads. Returns 0 for a
 * complete transfer. irq() samples PR7 (1 asserted, 0 deasserted, <0 error).
 */
int mocha_touch_xfer(void *ctx, unsigned char addr7,
		     const unsigned char *write_data, unsigned write_len,
		     unsigned char *read_data, unsigned read_len);
int mocha_touch_irq(void);
#endif
