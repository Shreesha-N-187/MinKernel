bits 64
default rel

global _start
extern kernel_main

section .bss
align 16
boot_stack_bottom:
    resb 16384
boot_stack_top:

section .text
_start:
    cli
    cld

    lea rsp, [boot_stack_top]
    xor rbp, rbp

    call kernel_main

.halt:
    cli
    hlt
    jmp .halt
