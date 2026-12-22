/* SPDX-License-Identifier: GPL-2.0+
 * Isolated continuation for an owner already running a normal Mocha A15 AP.
 * See README.md for the cold NS SVC, coherence, memory and GIC prerequisites.
 * Link the three immutable owner page symbols before any AP can enter here.
 */
.syntax unified
.cpu cortex-a15
.arm
.text
.global owned_secondary, owned_secondary_hold
.type owned_secondary,%function
owned_secondary:
    isb                             @ synchronize the stock SCTLR write before inspecting state
    mrs r4, cpsr
    ubfx r4, r4, #0, #10
    movw r5, #0x1d3                 @ LE A32 SVC with A/I/F masked
    cmp r4, r5
    bne owned_secondary_hold
    mrc p15, 0, r4, c0, c0, 0
    lsr r5, r4, #24
    cmp r5, #0x41
    ubfx r4, r4, #4, #12
    movw r5, #0xc0f
    cmpeq r4, r5                    @ ARM Cortex-A15
    bne owned_secondary_hold
    mrc p15, 0, r7, c1, c0, 0
    cmp r0, r7                      @ exact r0 delivered by the normal sequence
    bne owned_secondary_hold
    tst r7, #5                      @ turning off live translation or D-cache is unsafe
    bne owned_secondary_hold
    and r5, r7, #0x1800
    cmp r5, #0x1800                 @ normal path requested I and Z
    bne owned_secondary_hold
    mrc p15, 0, r8, c0, c0, 5
    eor r8, r8, #0x80000000         @ full physical MPIDR, M=1, U=0, G affinities 1..3
    sub r3, r8, #1
    cmp r3, #2
    bhi owned_secondary_hold

    adr r6, .Lpages
    ldm r6, {r0-r2}
    cmp r0, r1
    cmpne r0, r2
    cmpne r1, r2
    beq owned_secondary_hold        @ no AP shares a reservation
    ldr r0, [r6, r3, lsl #2]
    movw r5, #0xfff
    tst r0, r5
    bne owned_secondary_hold
    cmp r0, #0x80000000
    blo owned_secondary_hold
    movw r5, #0
    movt r5, #0xf1f0
    cmp r0, r5
    bhs owned_secondary_hold
    add r6, r0, #0xf00
    ldr r4, [r6]
    movw r5, #0x504d
    movt r5, #0x3141
    cmp r4, r5                      @ same MPA1 descriptor the resident will use
    ldreq r4, [r6, #4]
    cmpeq r4, r8                    @ never enter a neighbor's code
    bne owned_secondary_hold
    ldr r9, [r6, #16]               @ requested SCTLR.Z in the existing descriptor
    cmp r9, #0
    cmpne r9, #0x800
    bne owned_secondary_hold

    dsb sy
    mrc p15, 0, r4, c1, c0, 1
    tst r4, #0x40
    bne .Lsmp_ready
    orr r4, r4, #0x40               @ owner permits this local ACTLR operation
    mcr p15, 0, r4, c1, c0, 1
    isb
    mrc p15, 0, r5, c1, c0, 1
    cmp r5, r4                      @ an ignored write cannot qualify the core
    bne owned_secondary_hold
.Lsmp_ready:
    bic r7, r7, #0x1800
    orr r7, r7, r9                  @ preserve every SCTLR bit outside I/Z
    dsb sy
    mcr p15, 0, r7, c1, c0, 0
    isb
    mrc p15, 0, r4, c1, c0, 0
    cmp r4, r7
    bne owned_secondary_hold
    mov r4, #0
    mcr p15, 0, r4, c7, c5, 0      @ ICIALLU and BPIALL on this PE
    mcr p15, 0, r4, c7, c5, 6
    dsb sy
    isb
    add r4, r0, #0xb00
    bx r4                           @ only the unchanged public resident_enter
owned_secondary_hold:
    b owned_secondary_hold          @ also safe on a malformed mode or interrupt mask
.size owned_secondary, .-owned_secondary
.balign 4
.Lpages:
    .word owner_cpu1_page, owner_cpu2_page, owner_cpu3_page
.section .note.GNU-stack,"",%progbits
