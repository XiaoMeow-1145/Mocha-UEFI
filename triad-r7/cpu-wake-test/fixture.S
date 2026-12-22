/* Generic QEMU virt ROM fixture only. No PSCI, reset release or Tegra address. */
.syntax unified
.arch armv7-a
.arm
.equ SHARED, 0x41000000               @ separate from the boot DT at RAM base
.equ PAGE,   0x41001000
.equ GICD,   0x08000000
.equ GICC,   0x08010000
.equ UART,   0x09000000
.text
.global _start, arm_target, thumb_target
_start:
    cpsid aif
    mrc p15, 0, r0, c0, c0, 5
    and r0, r0, #0xff
    ldr r8, =SHARED
    ldr r9, =GICD
    ldr r10, =GICC
    mov r3, #1                      @ secure Group 0; non-split EOI
    str r3, [r10]
    mov r3, #0xff
    str r3, [r10, #4]
    dsb sy
    cmp r0, #0
    beq bsp
    cmp r0, #1
    beq ap
    cmp r0, #2
    beq sender
idle: wfi
    b idle

bsp:
    ldr r11, =PAGE
    mov r0, #0
    mov r1, #0
zero_page:
    str r0, [r11, r1]
    add r1, r1, #4
    cmp r1, #4096
    blo zero_page
    ldr r0, =park_copy
    add r1, r11, #0x800
    ldr r2, =park_size
copy: ldr r3, [r0], #4
    str r3, [r1], #4
    subs r2, r2, #4
    bne copy
    mvn r0, #0
    str r0, [r11]
    add r0, r11, #0xf00
    movw r1, #0x3242
    str r1, [r0, #0x14]             @ fixture generation
    ldr r1, =0x314e574f
    str r1, [r0, #0x18]
    movw r1, #0x0805                @ require sender interface 2, SGI 5
    str r1, [r0, #0x1c]
    mov r0, #1
    str r0, [r9]                    @ virtual GICD_CTLR
    ldr r7, =UART
    movw r1, #0x301
    str r1, [r7, #0x30]             @ enable fixture control UART
    dsb sy
    str r0, [r8]                    @ initialized; AP may enter test section

command:
    ldr r0, [r7, #0x18]
    tst r0, #0x10
    bne command
    ldr r4, [r7]
    and r4, r4, #0xff
    cmp r4, #'p'                    @ BSP progress, no SGI / mailbox access
    beq done
    cmp r4, #'s'                    @ same SGI, wrong sender CPU0
    moveq r0, #5
    beq from_bsp
    cmp r4, #'n'                    @ correct sender CPU2, wrong SGI
    moveq r0, #6
    beq from_sender
    cmp r4, #'q'                    @ correct qualifying token / replay
    moveq r0, #5
    beq from_sender
    cmp r4, #'i'                    @ wrong processor ID plus second wake
    bne write_target
    ldr r0, =arm_target
    str r0, [r11, #8]
    mov r0, #2
    dsb sy
    str r0, [r11]
    mov r0, #9
    b from_bsp
write_target:
    cmp r4, #'a'                    @ ARM and Thumb: fill only, no wake
    ldreq r0, =arm_target
    beq write_slot
    cmp r4, #'t'
    ldreq r0, =thumb_target
    beq write_slot
    b idle
write_slot:
    str r0, [r11, #8]
    mov r1, #0
    str r1, [r11, #12]
    dsb sy
    mov r1, #1
    str r1, [r11]
    b done
from_bsp:
    orr r0, r0, #0x20000            @ target interface 1, SGIR CPU0 origin
    dsb sy
    str r0, [r9, #0xf00]
    dsb sy
    b done
from_sender:
    dsb sy
    str r0, [r8, #12]
await_sender:
    ldr r1, [r8, #12]
    cmp r1, #0
    bne await_sender
    dmb sy
done:
    ldr r1, [r8, #16]
    add r1, r1, #1
    str r4, [r8, #20]
    dsb sy
    str r1, [r8, #16]               @ completed UART command count
    b command

sender:
    ldr r3, [r9, #0x800]            @ banked ITARGETSR0 on CPU2
    str r3, [r8, #8]
next_sgi:
    ldr r0, [r8, #12]
    cmp r0, #0
    beq next_sgi
    dmb sy
    orr r0, r0, #0x20000
    str r0, [r9, #0xf00]
    dsb sy
    mov r0, #0
    str r0, [r8, #12]
    b next_sgi

ap:
    ldr r4, [r8]
    cmp r4, #0
    beq ap
    dmb sy
    ldr r4, [r9, #0x800]
    str r4, [r8, #4]
    ldr r5, =0x02020202             @ ITARGETSR banked interface for this fixture
    cmp r4, r5
    bne idle
    ldr r0, =PAGE
    mov r1, #1
    mov r2, r10
    mov r3, #0
    add r4, r0, #0x800
    dsb sy
    isb
    bx r4                           @ inner unit under test; NOT the board entry

arm_target:
    mov r1, #0x41
    b target_record
.thumb
.thumb_func
thumb_target:
    movs r1, #0x54
    ldr r3, =target_record
    bx r3
.arm
target_record:
    ldr r2, =SHARED
    str r0, [r2, #28]
    mrc p15, 0, r3, c0, c0, 5
    str r3, [r2, #32]
    dsb sy
    str r1, [r2, #24]               @ written only by the executed target
    b idle
.ltorg
.balign 4
park_copy:
.incbin "park.bin"
.equ park_size, . - park_copy
