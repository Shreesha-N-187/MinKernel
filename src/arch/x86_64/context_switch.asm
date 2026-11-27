BITS 64

section .text

global kthread_context_switch
; void kthread_context_switch(uint64_t *old_rsp, uint64_t new_rsp)
; RDI = old_rsp, RSI = new_rsp
kthread_context_switch:
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov [rdi], rsp
    mov rsp, rsi

    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

global kthread_trampoline
extern kthread_entry_wrapper
kthread_trampoline:
    ; R12 = entry function pointer, R13 = void *arg
    mov rdi, r12
    mov rsi, r13
    sti
    call kthread_entry_wrapper
.hang:
    cli
    hlt
    jmp .hang

section .note.GNU-stack noalloc noexec nowrite
