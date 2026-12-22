.syntax unified
.cpu cortex-a15
.fpu neon-vfpv4
.arm
.text
.global _start
_start:
    cpsid if
    ldr sp, =0x40300000
    ldr r0, =lab_vectors
    mcr p15, 0, r0, c12, c0, 0
    isb sy
    @ The linked ARM kernel memcpy uses NEON. Enable it for this PL1 guest.
    mrc p15, 0, r0, c1, c0, 2
    bic r0, r0, #0x00f00000
    orr r0, r0, #0x00500000
    mcr p15, 0, r0, c1, c0, 2
    isb sy
    mov r0, #0x40000000
    vmsr fpexc, r0
    isb sy
    ldr r4, =0x40200000
    mov r1, #0
    mov r2, #4096
    mov r0, r4
1:  str r1, [r0], #4
    subs r2, r2, #1
    bne 1b
    @ Ordinary, non-cached 1 MiB sections. Only guest RAM is mapped.
    ldr r1, =0x40001c02
    add r0, r4, #0x1000
    mov r2, #64
2:  str r1, [r0], #4
    add r1, r1, #0x100000
    subs r2, r2, #1
    bne 2b
    ldr r1, =0x41001c02
    str r1, [r4, #0x400]    @ DLL's preferred virtual base: 0x10000000
    ldr r1, =0x42001c02
    str r1, [r4, #0x10]     @ SYS's preferred virtual base: 0x00400000
    mov r0, #0
    mcr p15, 0, r0, c2, c0, 2
    mcr p15, 0, r4, c2, c0, 0
    mcr p15, 0, r0, c8, c7, 0
    mov r0, #1
    mcr p15, 0, r0, c3, c0, 0
    dsb sy
    isb sy
    mrc p15, 0, r0, c1, c0, 0
    orr r0, r0, #1
    mcr p15, 0, r0, c1, c0, 0
    isb sy
    bl exercise
3:  wfi
    b 3b
.balign 32
lab_vectors:
.irp n,0,1,2,3,4,5,6,7
    b lab_fault_\n
.endr
.irp n,0,1,2,3,4,5,6,7
lab_fault_\n:
    mov r0, #\n+1
    b lab_fault
.endr
lab_fault:
    @ Publish syndrome and banked exception LR before the completion word.
    ldr r1, =0x40101000
    str lr, [r1, #4]
    mrs r2, spsr
    str r2, [r1, #8]
    mrc p15, 0, r2, c5, c0, 0
    str r2, [r1, #12]
    mrc p15, 0, r2, c6, c0, 0
    str r2, [r1, #16]
    dsb sy
    str r0, [r1]
    dsb sy
4:  wfi
    b 4b
.ltorg
.align 2
.thumb
.thumb_func
.global builder_header
builder_header:
    push.w {r4, r5, r7, r10, r11, lr}
    mov r7, r0
    mov r10, r1
    @ Exact straight-line copy from the hashed service; absolute GUID pointers
    @ still target its preferred address. No call into an emulated COM object.
    .incbin "header.thumb"
    pop.w {r4, r5, r7, r10, r11, pc}
.section .note.GNU-stack,"",%progbits
