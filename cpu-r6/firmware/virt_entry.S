/* QEMU virt only. No reset vector installation or device power operations. */
.syntax unified
.arch armv7-a
.arch_extension virt
.arm
.section .text.boot, "ax", %progbits
.global _start, virt_ap_start, virt_os_entry, virt_cpu_on, virt_off
_start:
    cpsid aif
    setend le
    ldr sp, =lab_stacks+4096
    b lab_bsp
virt_ap_start:
    cpsid aif
    setend le
    mrc p15, 0, r0, c0, c0, 5
    and r0, r0, #3
    add r1, r0, #1
    ldr sp, =lab_stacks
    add sp, sp, r1, lsl #12
    b lab_ap
virt_os_entry:
    mrs r0, cpsr
    mrc p15, 0, r1, c1, c0, 0
    mrc p15, 0, r2, c0, c0, 5
    mrc p15, 0, r3, c0, c0, 0
    and r4, r2, #3
    add r4, r4, #1
    ldr sp, =lab_stacks
    add sp, sp, r4, lsl #12
    b lab_os
virt_cpu_on:                        @ QEMU HVC PSCI, *not* the Tegra backend
    mov r1, r0
    ldr r2, =virt_ap_start
    mov r3, #0
    movw r0, #3
    movt r0, #0x8400
    hvc #0
    bx lr
virt_off:
    movw r0, #8                    @ QEMU PSCI SYSTEM_OFF to terminate lab
    movt r0, #0x8400
    hvc #0
1:  wfi
    b 1b
.section .note.GNU-stack,"",%progbits
