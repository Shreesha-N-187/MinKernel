#ifndef MIN_KERNEL_X86_64_EXCEPTION_FRAME_H
#define MIN_KERNEL_X86_64_EXCEPTION_FRAME_H

#include <stdint.h>
#include <stddef.h>

struct x86_64_exception_frame {
    uint64_t r15;
    uint64_t r14;
    uint64_t r13;
    uint64_t r12;
    uint64_t r11;
    uint64_t r10;
    uint64_t r9;
    uint64_t r8;
    uint64_t rbp;
    uint64_t rdi;
    uint64_t rsi;
    uint64_t rdx;
    uint64_t rcx;
    uint64_t rbx;
    uint64_t rax;

    uint64_t vector;
    uint64_t error_code;

    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
};

_Static_assert(sizeof(struct x86_64_exception_frame) == 160,
               "Incorrect exception frame size");

_Static_assert(offsetof(struct x86_64_exception_frame, r15) == 0,
               "Incorrect r15 offset");
_Static_assert(offsetof(struct x86_64_exception_frame, r14) == 8,
               "Incorrect r14 offset");
_Static_assert(offsetof(struct x86_64_exception_frame, r13) == 16,
               "Incorrect r13 offset");
_Static_assert(offsetof(struct x86_64_exception_frame, r12) == 24,
               "Incorrect r12 offset");
_Static_assert(offsetof(struct x86_64_exception_frame, r11) == 32,
               "Incorrect r11 offset");
_Static_assert(offsetof(struct x86_64_exception_frame, r10) == 40,
               "Incorrect r10 offset");
_Static_assert(offsetof(struct x86_64_exception_frame, r9) == 48,
               "Incorrect r9 offset");
_Static_assert(offsetof(struct x86_64_exception_frame, r8) == 56,
               "Incorrect r8 offset");
_Static_assert(offsetof(struct x86_64_exception_frame, rbp) == 64,
               "Incorrect rbp offset");
_Static_assert(offsetof(struct x86_64_exception_frame, rdi) == 72,
               "Incorrect rdi offset");
_Static_assert(offsetof(struct x86_64_exception_frame, rsi) == 80,
               "Incorrect rsi offset");
_Static_assert(offsetof(struct x86_64_exception_frame, rdx) == 88,
               "Incorrect rdx offset");
_Static_assert(offsetof(struct x86_64_exception_frame, rcx) == 96,
               "Incorrect rcx offset");
_Static_assert(offsetof(struct x86_64_exception_frame, rbx) == 104,
               "Incorrect rbx offset");
_Static_assert(offsetof(struct x86_64_exception_frame, rax) == 112,
               "Incorrect rax offset");
_Static_assert(offsetof(struct x86_64_exception_frame, vector) == 120,
               "Incorrect vector offset");
_Static_assert(offsetof(struct x86_64_exception_frame, error_code) == 128,
               "Incorrect error code offset");
_Static_assert(offsetof(struct x86_64_exception_frame, rip) == 136,
               "Incorrect rip offset");
_Static_assert(offsetof(struct x86_64_exception_frame, cs) == 144,
               "Incorrect cs offset");
_Static_assert(offsetof(struct x86_64_exception_frame, rflags) == 152,
               "Incorrect rflags offset");

#endif
