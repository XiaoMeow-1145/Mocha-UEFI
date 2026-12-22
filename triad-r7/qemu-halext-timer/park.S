/*
 * QEMU-only secondary CPU code for the four-CPU lab (not Mocha board code).
 *
 * boot   loaded by QEMU at 0xbff00000 (memory the firmware reserves); CPU1-3 start here (the virt machine leaves them running when no
 *        PSCI conduit is active). Each waits until the firmware writes the address of its own parking
 *        loop into table[cpu], then jumps there.
 * loop   position independent; the firmware copies it to offset 0x800 of each CPU's parking page (the
 *        half of the page reserved for firmware by the ARM multiprocessor startup protocol, version 1).
 *        It enables the GIC CPU interface, waits in WFI, acknowledges whatever interrupt woke it, and
 *        when the mailbox names this CPU and holds a jump address, clears the address and jumps there
 *        with r0 = the page's physical address.
 */
	.arch armv7-a
	.arm
	.text
boot:
	mrc	p15, 0, r5, c0, c0, 5
	and	r5, r5, #3
	adr	r4, table
1:	ldr	r1, [r4, r5, lsl #2]
	cmp	r1, #0
	beq	1b
	bx	r1
	.org	0x100
table:
	.word	0, 0, 0, 0
	.org	0x200
loop:
	adr	r4, loop
	sub	r4, r4, #0x800			@ the parking page
	mrc	p15, 0, r5, c0, c0, 5
	and	r5, r5, #3			@ this CPU's number = its GIC interface number = its ACPI UID
	ldr	r6, gicc
	mov	r1, #0xff
	str	r1, [r6, #4]			@ GICC_PMR
	mov	r1, #3
	str	r1, [r6, #0]			@ GICC_CTLR: both groups
2:	dsb
	wfi
	ldr	r1, [r6, #0xc]			@ GICC_IAR
	ldr	r2, spurious
	and	r3, r1, r2
	cmp	r3, #1020
	strlo	r1, [r6, #0x10]			@ GICC_EOIR
	ldr	r1, [r4, #0]			@ mailbox: processor ID
	cmp	r1, r5
	bne	2b
	ldr	r7, [r4, #8]			@ mailbox: jump address
	cmp	r7, #0
	beq	2b
	mov	r1, #0
	str	r1, [r4, #8]			@ acknowledge
	dsb
	mov	r0, r4
	bx	r7
gicc:
	.word	0x08010000
spurious:
	.word	0x3ff
loop_end:
