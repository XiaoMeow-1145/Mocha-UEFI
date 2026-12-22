/* Tegra124 late AP entry. No reset/power operations, no MMIO writes.
 * r0 = trusted permanently reserved 4KiB physical mailbox (checked by BSP).
 * +0xf00 descriptors (u32 LE): MPA1, expected Aff[2:0], expected GICC ID,
 * separate reserved trace page PA (0 = off), expected reset SCTLR.Z (0/0x800).
 * parking_v1 at +0x800. Enter A32 in privileged mode *after* board-owned
 * power/reset, cache invalidation/coherency and GIC setup. Hold on rejection.
 * The adapter cannot authenticate an allocator, security state or prior init.
 */
.syntax unified
.arch armv7-a
.arm
.section .text.tegra_late, "ax", %progbits
.global mocha_late, mocha_late_hold, mocha_late_end
.type mocha_late, %function
mocha_late:
    mov r12, #1
    mrs r4, cpsr
    ubfx r4, r4, #0, #10
    movw r5, #0x1d3                @ A32 SVC LE, AIF masked
    cmp r4, r5
    bne .Lreject
    mov r12, #2
    mrc p15, 0, r4, c0, c0, 0
    lsr r5, r4, #24
    cmp r5, #0x41
    bne .Lreject
    ubfx r4, r4, #4, #12
    movw r5, #0xc0f                @ Cortex-A15
    cmp r4, r5
    bne .Lreject
    mrc p15, 0, r7, c1, c0, 0
    movw r4, #0x1005               @ MMU, I and D caches off
    tst r7, r4
    bne .Lreject
    mov r12, #3
    movw r4, #0x0fff
    tst r0, r4
    bne .Lreject
    cmp r0, #0x80000000
    blo .Lreject
    movw r8, #0
    movt r8, #0xf1f0               @ minus R6 top 225MiB carve-out
    cmp r0, r8
    bhs .Lreject
    add r6, r0, #0xf00
    ldr r4, [r6]
    movw r5, #0x504d
    movt r5, #0x3141
    cmp r4, r5
    bne .Lreject
    ldr r4, [r6, #16]
    and r5, r7, #0x800
    cmp r5, r4
    bne .Lreject
    ldr r3, [r6, #12]
    cmp r3, #0
    beq .Lmap_ok
    movw r4, #0x0fff
    tst r3, r4
    bne .Lreject
    cmp r3, #0x80000000
    blo .Lreject
    cmp r3, r8
    bhs .Lreject
    cmp r3, r0
    beq .Lreject
.Lmap_ok:
    mov r12, #4
    movw r5, #0x0804
    movt r5, #0x7000
    ldr r4, [r5]                   @ APB_MISC_GP_HIDREV
    ubfx r4, r4, #8, #8
    cmp r4, #0x40
    bne .Lreject
    movw r5, #0x702c
    movt r5, #0x6000
    ldr r4, [r5]                   @ FLOW cluster control: G=0, LP=1
    tst r4, #1
    bne .Lreject
    mov r12, #5
    mrc p15, 0, r4, c0, c0, 5
    lsr r5, r4, #30
    cmp r5, #2                     @ MPIDR.M=1 U=0
    bne .Lreject
    bic r4, r4, #0xff000000
    cmp r4, #1
    blo .Lreject
    cmp r4, #3
    bhi .Lreject
    ldr r5, [r6, #4]
    cmp r4, r5
    bne .Lreject
    mov r12, #6
    mrc p15, 0, r4, c1, c0, 1
    tst r4, #0x40                  @ ACTLR.SMP is a check, not a cache proof
    beq .Lreject
    mov r12, #7
    movw r7, #0x1000
    movt r7, #0x5004               @ R6 GICD
    ldr r4, [r7]
    tst r4, #1
    beq .Lreject
    ldrb r4, [r7, #0x800]          @ banked ITARGETSR0, one-hot target
    ldr r1, [r6, #8]
    cmp r1, #7
    bhi .Lreject
    mov r5, #1
    lsl r5, r5, r1
    cmp r4, r5
    bne .Lreject
    add r2, r7, #0x1000            @ R6 GICC
    ldr r4, [r2]
    tst r4, #1
    beq .Lreject
    tst r4, #0x600                 @ do not support split EOI
    bne .Lreject
    ldr r4, [r2, #4]               @ reject an all-masked PMR
    tst r4, #0xff
    beq .Lreject
    mov r12, #0
    dsb sy
    isb
    add r4, r0, #0x800
    bx r4
mocha_late_hold:
.Lreject:
    cpsid aif
.Lhold:
    dsb sy
    wfi
    b .Lhold
mocha_late_end:
.size mocha_late, . - mocha_late
.section .note.GNU-stack,"",%progbits
