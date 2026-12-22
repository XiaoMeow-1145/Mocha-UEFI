/* ARMv7 parking protocol v1, A32, position independent, no stack or literal pool.
 * Copy [parking_v1, parking_v1_end) to each AP mailbox at +0x800.
 * Entry: r0=4KiB physical page, r1=verified GICv2 CPU Interface Number,
 * r2=banked GICC base, r3=0 or permanently reserved 40-byte uncached trace.
 * The adapter owns hardware release, cache/coherency, PL1, GIC setup and memory
 * attributes. Enter with IRQ/FIQ/abort masked, MMU/I/D off, little endian.
 * Only SGIs may be routed to a parked AP; EOImode must be zero. No runtime
 * services, SoC addresses, power writes or silent ID=MPIDR assumption here.
 * Trace offsets: magic, MPIDR, MIDR, CPSR, SCTLR, GICC_CTLR, wait reason,
 * number of wait attempts, last full INTACK, number of SGIs consumed.
 */
.syntax unified
.arch armv7-a
.arm
.section .text.park, "ax", %progbits
.balign 4
.global parking_v1, parking_v1_end
.type parking_v1, %function
parking_v1:
    cmp     r3, #0
    beq     .Lcheck
    mrc     p15, 0, r4, c0, c0, 5
    str     r4, [r3, #4]
    mrc     p15, 0, r4, c0, c0, 0
    str     r4, [r3, #8]
    mrs     r4, cpsr
    str     r4, [r3, #12]
    mrc     p15, 0, r4, c1, c0, 0
    str     r4, [r3, #16]
    ldr     r4, [r2]
    str     r4, [r3, #20]
    movw    r4, #0x4150
    movt    r4, #0x4b52             @ bytes "PARK"
    dsb     sy
    str     r4, [r3]
    dsb     sy
.Lcheck:
    ldr     r4, [r0]
    cmp     r4, r1
    bne     .Lid
    dmb     sy
    ldr     r5, [r0, #8]
    ldr     r6, [r0, #12]
    cmp     r6, #0                   @ reject, never truncate a >4GiB pointer
    bne     .Lwide
    cmp     r5, #0
    beq     .Lzero
    dmb     sy
    ldr     r4, [r0]
    cmp     r4, r1
    bne     .Lid
    mov     r4, #0
    str     r4, [r0, #8]
    str     r4, [r0, #12]
    dsb     sy                        @ acknowledge the entire 64-bit slot first
    bx      r5                        @ leave the ID and all other OS bytes alone
.Lid:
    mov     r4, #1
    b       .Lwait
.Lwide:
    mov     r4, #3
    b       .Lwait
.Lzero:
    mov     r4, #2
.Lwait:
    cmp     r3, #0
    beq     .Lwfi
    str     r4, [r3, #24]
    ldr     r4, [r3, #28]
    add     r4, r4, #1
    str     r4, [r3, #28]
.Lwfi:
    dsb     sy
    wfi
    @ False SGIs must not remain pending and turn WFI into a busy loop.
    @ HPPIR does not acknowledge an unrelated IRQ; keep full IAR for EOIR.
    ldr     r4, [r2, #0x18]
    ubfx    r5, r4, #0, #10
    cmp     r5, #15
    bhi     .Lcheck
    ldr     r4, [r2, #0x0c]
    ubfx    r5, r4, #0, #10
    cmp     r5, #1020                 @ GIC special IDs: do not EOI
    bhs     .Lcheck
    str     r4, [r2, #0x10]
    dsb     sy
    cmp     r3, #0
    beq     .Lcheck
    str     r4, [r3, #32]
    ldr     r5, [r3, #36]
    add     r5, r5, #1
    str     r5, [r3, #36]
    dsb     sy
    b       .Lcheck
parking_v1_end:
.size parking_v1, . - parking_v1
.if (. - parking_v1) > 2048
.error "parking code does not fit in firmware half"
.endif
.section .note.GNU-stack,"",%progbits
