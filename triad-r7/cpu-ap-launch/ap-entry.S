/* SPDX-License-Identifier: GPL-2.0+
 * Mocha R7 AP non-secure entry. NOT linked into any board build.
 *
 * The boot CPU copies this image, with mocha_ap_pages filled in, to its own
 * parking page +0x800 and registers that address with SMC 0x82000001. The
 * stock TLK monitor sends every CPU1-3 that comes out of reset here in NS
 * SVC with A/I/F masked; r0-r14 are undefined (../cpu-stock-monitor). On
 * that path the monitor has cleared ACTLR, set NSACR.NS_SMP, put this core's
 * SGIs/PPIs in Group 1 and enabled its GIC CPU interface.
 *
 * Position independent, no stack, no normal-memory writes. It checks the
 * state, picks this core's page by MPIDR, sets ACTLR.SMP (as Linux does on
 * this path), sets the GIC CPU interface to the Linux values, then enters the
 * unchanged resident_enter with r0 = page. Any mismatch holds in WFI here.
 */
.syntax unified
.arch armv7-a
.arm
.section .text.ap_entry,"ax",%progbits
.global mocha_ap_entry, mocha_ap_pages, mocha_ap_entry_end
.type mocha_ap_entry,%function
mocha_ap_entry:
    mrs r4, cpsr
    ubfx r4, r4, #0, #10
    movw r5, #0x1d3                 @ A32 LE SVC, A/I/F masked
    cmp r4, r5
    bne .Lhold
    mrc p15, 0, r4, c0, c0, 0       @ MIDR: ARM Cortex-A15
    lsr r5, r4, #24
    cmp r5, #0x41
    ubfx r4, r4, #4, #12
    movw r5, #0xc0f
    cmpeq r4, r5
    bne .Lhold
    mrc p15, 0, r4, c1, c0, 0       @ SCTLR: MMU, D and I caches still off
    movw r5, #0x1005
    tst r4, r5
    bne .Lhold
    mrc p15, 0, r8, c0, c0, 5       @ MPIDR: M=1 U=0, cluster 0, Aff0 1..3
    eor r8, r8, #0x80000000
    sub r3, r8, #1
    cmp r3, #2
    bhi .Lhold

    adr r6, mocha_ap_pages
    ldr r0, [r6, r3, lsl #2]
    movw r5, #0xfff
    tst r0, r5
    bne .Lhold
    cmp r0, #0x80000000             @ same window as the resident's late check
    blo .Lhold
    movw r5, #0
    movt r5, #0xf1f0
    cmp r0, r5
    bhs .Lhold
    add r6, r0, #0xf00
    ldr r4, [r6]
    movw r5, #0x504d
    movt r5, #0x3141
    cmp r4, r5                      @ MPA1 descriptor on that page
    ldreq r4, [r6, #4]
    cmpeq r4, r8                    @ never enter another core's page
    bne .Lhold

    mrc p15, 0, r4, c1, c0, 1       @ ACTLR.SMP, permitted by NSACR.NS_SMP
    orr r4, r4, #0x40
    mcr p15, 0, r4, c1, c0, 1
    isb
    mrc p15, 0, r5, c1, c0, 1
    tst r5, #0x40                   @ an ignored write cannot qualify the core
    beq .Lhold

    movw r7, #0x1000
    movt r7, #0x5004                @ GICD; offsets below are banked per CPU
    movw r4, #0
    movt r4, #0xffff
    str r4, [r7, #0x180]            @ ICENABLER0: no PPI can wake the resident
    movw r4, #0xffff
    str r4, [r7, #0x100]            @ ISENABLER0: SGIs
    add r7, r7, #0x1000             @ GICC
    mov r4, #0xf0
    str r4, [r7, #4]                @ PMR
    mov r4, #1
    str r4, [r7]                    @ CTLR: EnableGrp1, EOImodeNS=0
    dsb sy
    isb
    add r4, r0, #0xb00
    bx r4                           @ resident_enter with r0 = this core's page
.Lhold:
    cpsid if
1:  dsb sy
    wfi
    b 1b
.size mocha_ap_entry, .-mocha_ap_entry
.balign 4
mocha_ap_pages:                     @ CPU1..CPU3 page PAs, written by the boot CPU
    .word 0, 0, 0
mocha_ap_entry_end:
.section .note.GNU-stack,"",%progbits
