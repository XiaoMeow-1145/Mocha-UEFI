/* SPDX-License-Identifier: GPL-2.0+
 * AP-only Windows ARM parking v1; not a reset vector. The owner enters
 * resident_enter at PA+0xb00 with r0=its permanently reserved 4-KiB page.
 * Use only with the linked Tegra late entry and the contract in README.md.
 */
.syntax unified
.arch armv7-a
.arm

.section .text.resident_enter,"ax",%progbits
.global resident_enter
.type resident_enter,%function
resident_enter:
    sub r4, pc, #8
    sub r4, r4, #0xb00
    cmp r4, r0                      @ don't dereference a neighbor's page
    bne .Lentry_hold
    b mocha_late                    @ only this path may enter resident_park
.Lentry_hold:
    cpsid aif
1:  dsb sy
    wfi
    b 1b
.size resident_enter,.-resident_enter

.section .text.resident_park,"ax",%progbits
.global resident_park, resident_wait
.type resident_park,%function
resident_park:
    sub r4, pc, #8
    sub r4, r4, #0x800
    cmp r4, r0
    bne .Lreject
    cmp r3, #0                      @ no externally supplied trace pointer
    bne .Lreject
    add r9, r0, #0xf00              @ firmware-owned, never the OS reserved part
    ldr r4, [r9, #24]
    movw r5, #0x574f
    movt r5, #0x314e                @ "OWN1" extension
    cmp r4, r5
    bne .Lreject
    ldr r8, [r9, #20]               @ fresh nonzero generation from owner
    cmp r8, #0
    beq .Lreject
    ldr r10, [r9, #28]              @ owner-provided GICv2 source and SGI number
    movw r4, #0x1c0f                @ sender [12:10], SGI INTID [3:0]
    bics r5, r10, r4
    bne .Lreject
    lsr r4, r10, #10
    cmp r4, r1                      @ this must be a distinct owner, not self
    beq .Lreject
    mov r11, #0                     @ unqualified until an acknowledged wake
    add r9, r9, #32                 @ FW-private receipt, six u32s
    mov r4, #0
.Lfresh:
    ldr r5, [r9, r4]
    cmp r5, #0
    bne .Lreject
    add r4, r4, #4
    cmp r4, #24
    bne .Lfresh
    dmb sy
    ldr r4, [r0]                    @ must observe the cold invalid mailbox
    cmn r4, #1
    bne .Lreject
    ldr r4, [r0, #8]
    ldr r5, [r0, #12]
    orrs r4, r4, r5
    bne .Lreject
    str r8, [r9, #4]
    mrc p15, 0, r4, c0, c0, 5
    str r4, [r9, #8]
    str r1, [r9, #12]               @ late entry checked banked target for this ID
    str r0, [r9, #16]
    adr r4, resident_wait
    str r4, [r9, #20]
    movw r4, #0x5241
    movt r4, #0x314d                @ "ARM1": armed, NOT eligible for publication
    dsb sy
    str r4, [r9]
.Lwait:
    dsb sy
resident_wait:
    wfi
    ldr r4, [r2, #0x18]             @ GICC_HPPIR: do not take an unrelated IRQ
    ubfx r5, r4, #0, #10
    cmp r5, #1020
    bhs .Lpoll
    cmp r5, #15
    bhi .Lfault
    ldr r4, [r2, #0xc]              @ GICC_IAR: preserve SGI sender bits
    ubfx r5, r4, #0, #10
    cmp r5, #1020
    bhs .Lpoll                      @ no EOI for spurious/special INTIDs
    str r4, [r2, #0x10]             @ EOImode=0; complete every real acknowledge
    dsb sy
    cmp r5, #15                     @ SGI-only route invariant broken
    bhi .Lfault
    cmp r11, #0
    bne .Lpoll
    ubfx r6, r4, #0, #13            @ compare source and INTID, not SGI alone
    cmp r6, r10
    bne .Lwait
    dmb sy                          @ owner may qualify only a still-cold slot
    ldr r4, [r0]
    cmn r4, #1
    bne .Lfault
    ldr r4, [r0, #8]
    ldr r5, [r0, #12]
    orrs r4, r4, r5
    bne .Lfault
    mov r11, #1
    movw r4, #0x4452
    movt r4, #0x3159                @ "RDY1": woke and accepted the expected SGI
    dsb sy
    str r4, [r9]
    b .Lwait
.Lpoll:
    cmp r11, #0
    beq .Lwait
    ldr r4, [r0]
    cmp r4, r1
    bne .Lwait
    dmb sy
    ldr r6, [r0, #8]
    ldr r7, [r0, #12]
    cmp r7, #0                      @ AArch32: never truncate a wide address
    bne .Lwait
    bics r4, r6, #1                  @ reject address zero even with the Thumb bit
    beq .Lwait
    tst r6, #1                      @ BX selects Thumb; ARM targets are word aligned
    bne .Lconfirm
    tst r6, #2
    bne .Lwait
.Lconfirm:
    dmb sy
    ldr r4, [r0, #8]
    cmp r4, r6
    bne .Lwait
    ldr r4, [r0, #12]
    cmp r4, r7
    bne .Lwait
    ldr r4, [r0]
    cmp r4, r1
    bne .Lwait
    movw r4, #0x4f47
    movt r4, #0x454e                @ "GONE": no longer an eligible receipt
    str r4, [r9]
    dsb sy
    str r7, [r0, #8]                @ acknowledge only the 64-bit jump slot
    str r7, [r0, #12]
    dsb sy
    bx r6
.Lfault:
    movw r4, #0x4146
    movt r4, #0x4c49                @ "FAIL": bad interrupt route, cannot publish
    str r4, [r9]
    dsb sy
.Lreject:
    cpsid aif
2:  dsb sy
    wfi
    b 2b
.size resident_park,.-resident_park
.section .note.GNU-stack,"",%progbits
