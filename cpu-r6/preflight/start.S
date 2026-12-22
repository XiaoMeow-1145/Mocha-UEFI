/* SPDX-License-Identifier: GPL-2.0-only */
.syntax unified
.arch armv7ve
.arm
.section .text.start,"ax",%progbits
.global _start, stopped, painted, sctl_read, sample_midr, sample_mpidr
.type _start,%function
_start:
    mrs r3, cpsr                    @ preserve entry mode before any comparisons
    cmp r0, #0                     @ ARM Linux boot ABI
    bne stopped
    and r0, r3, #0x1f
    cmp r0, #0x13                  @ SVC
    cmpne r0, #0x1f                @ SYS
    bne stopped                    @ no HYP/MON/exception-mode register reads
sctl_read:
    mrc p15, 0, r1, c1, c0, 0
    tst r1, #5                     @ only MMU off and D-cache off; no maintenance
    bne stopped
    tst r3, #0x200                 @ little-endian data only
    bne stopped
    and r1, r3, #0xc0
    cmp r1, #0xc0                  @ require IRQ/FIQ already masked
    bne stopped
    adr r0, _start
    movw r1, #:lower16:_start
    movt r1, #:upper16:_start
    cmp r0, r1                     @ header kernel_addr is NOT a DRAM address
    bne stopped
    movw sp, #:lower16:_stack_top
    movt sp, #:upper16:_stack_top   @ stack bytes belong to the loaded payload
    mov r0, r2                     @ r2: sole allowed handoff pointer; never scan
    mov r4, r3
    bl framebuffer_from_handoff
    cmp r0, #0
    beq stopped                    @ never access an unproven framebuffer
sample_midr:
    mrc p15, 0, r1, c0, c0, 0
sample_mpidr:
    mrc p15, 0, r2, c0, c0, 5
    and r3, r4, #0x1f
    bl draw_screen
    dsb sy
painted:
    b painted                      @ one screen, no WFI, I/O, reset or return
stopped:
    b stopped
.size _start, .-_start
.section .rodata.font,"a",%progbits
.global r6_ascii
r6_ascii:
.incbin "r6-ascii.bin"
.section .note.GNU-stack,"",%progbits
