BITS 64
section .text
extern syscall_dispatch
extern syscall_kernel_rsp
extern syscall_user_rsp

global x86_syscall_entry
x86_syscall_entry:
    mov [rel syscall_user_rsp], rsp
    mov rsp, [rel syscall_kernel_rsp]
    push qword [rel syscall_user_rsp]
    push rcx
    push r11
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15
    push rdi
    push rsi
    push rdx
    push r8
    push r9
    push r10

    mov r8, r10
    mov rcx, rdx
    mov rdx, rsi
    mov rsi, rdi
    mov rdi, rax

    sti
    call syscall_dispatch
    cli

    pop r10
    pop r9
    pop r8
    pop rdx
    pop rsi
    pop rdi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    pop r11
    pop rcx
    pop rsp
    o64 sysret

global usermode_enter_trampoline
usermode_enter_trampoline:
    cli
    mov ax, 0x1B
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    push qword 0x1B
    push rsi
    push qword 0x202
    push qword 0x23
    push rdi
    iretq

section .note.GNU-stack noalloc noexec nowrite
