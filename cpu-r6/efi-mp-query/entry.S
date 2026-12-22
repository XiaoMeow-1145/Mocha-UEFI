/* The PE loader rebases the one HIGHLOW literal before this Thumb entry. */
.syntax unified
.thumb
.section .entry,"ax",%progbits
.global _start
.type _start,%function
.thumb_func
_start:
    ldr r3, entry_target
    bx r3
.balign 4
.global entry_target
entry_target:
    .word efi_main
.size _start, .-_start
.section .note.GNU-stack,"",%progbits
