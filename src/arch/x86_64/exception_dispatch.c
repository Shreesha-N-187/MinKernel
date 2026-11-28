#include <stdint.h>
#include "kernel/arch/x86_64/exception_frame.h"
#include "kernel/arch/x86_64/syscall.h"
#include "kernel/drivers/serial.h"
#include "kernel/mm/vmm.h"

static const char *const exception_names[32] = {
    "#DE Divide Error",
    "#DB Debug",
    "NMI Non-Maskable Interrupt",
    "#BP Breakpoint",
    "#OF Overflow",
    "#BR Bound Range Exceeded",
    "#UD Invalid Opcode",
    "#NM Device Not Available",
    "#DF Double Fault",
    "Coprocessor Segment Overrun",
    "#TS Invalid TSS",
    "#NP Segment Not Present",
    "#SS Stack-Segment Fault",
    "#GP General Protection Fault",
    "#PF Page Fault",
    "Reserved (15)",
    "#MF x87 Floating-Point Exception",
    "#AC Alignment Check",
    "#MC Machine Check",
    "#XM SIMD Floating-Point Exception",
    "#VE Virtualization Exception",
    "#CP Control Protection Exception",
    "Reserved (22)", "Reserved (23)", "Reserved (24)", "Reserved (25)",
    "Reserved (26)", "Reserved (27)",
    "#HV Hypervisor Injection Exception",
    "#VC VMM Communication Exception",
    "#SX Security Exception",
    "Reserved (31)"
};

static void serial_put_hex64(uint64_t val)
{
    static const char hex[] = "0123456789ABCDEF";
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; ++i) {
        buf[2 + i] = hex[(val >> ((15 - i) * 4)) & 0xF];
    }
    buf[18] = '\0';
    serial_puts(buf);
}

static inline uint64_t read_cr2(void)
{
    uint64_t val = 0;
    __asm__ volatile ("mov %%cr2, %0" : "=r"(val));
    return val;
}

static inline uint64_t read_cr3(void)
{
    uint64_t val = 0;
    __asm__ volatile ("mov %%cr3, %0" : "=r"(val));
    return val;
}

static void print_page_fault_details(uint64_t err)
{
    serial_puts("  CR2 (Fault Addr): ");
    serial_put_hex64(read_cr2());
    serial_puts("\n  PF Cause   : ");
    serial_puts((err & (1ULL << 0)) ? "Protection violation" : "Non-present page");
    serial_puts((err & (1ULL << 1)) ? " | Write" : " | Read");
    serial_puts((err & (1ULL << 2)) ? " | User (CPL=3)" : " | Supervisor (CPL=0)");
    if (err & (1ULL << 3)) {
        serial_puts(" | Reserved-bit set");
    }
    if (err & (1ULL << 4)) {
        serial_puts(" | Instruction fetch (NX)");
    }
    serial_puts("\n");
}

void exception_dispatch(struct x86_64_exception_frame *frame)
{
    bool from_user = (frame->cs & 0x3ULL) == 3ULL;

    if (frame->vector == 14) {
        uint64_t cr2 = read_cr2();
        uintptr_t cr3 = (uintptr_t)(read_cr3() & VMM_ADDR_MASK);
        vmm_pf_result_t pf_res = vmm_handle_page_fault(cr3, (uintptr_t)cr2, frame->error_code);
        if (pf_res == VMM_PF_HANDLED) {
            return;
        }
        if (pf_res == VMM_PF_GUARD_VIOLATION && from_user) {
            serial_puts("\n[MinKernel] Stack guard page hit (CPL=3) RIP=");
            serial_put_hex64(frame->rip);
            serial_puts(" CR2=");
            serial_put_hex64(cr2);
            serial_puts(" -> terminating user task.\n");
            usermode_abort_from_fault(frame->vector);
        }
    }

    if (from_user) {
        serial_puts("\n[MinKernel] User process fault (CPL=3): ");
        if (frame->vector < 32) {
            serial_puts(exception_names[frame->vector]);
        } else {
            serial_puts("Unknown Vector");
        }
        serial_puts(" RIP=");
        serial_put_hex64(frame->rip);
        if (frame->vector == 14) {
            serial_puts(" CR2=");
            serial_put_hex64(read_cr2());
        }
        serial_puts(" -> terminating user task.\n");
        usermode_abort_from_fault(frame->vector);
    }

    serial_puts("\n[MinKernel] FATAL CPU EXCEPTION\n");
    serial_puts("  Exception  : ");
    if (frame->vector < 32) {
        serial_puts(exception_names[frame->vector]);
    } else {
        serial_puts("Unknown Vector");
    }
    serial_puts(" (");
    serial_put_hex64(frame->vector);
    serial_puts(")\n  Error Code : ");
    serial_put_hex64(frame->error_code);
    serial_puts("\n");

    if (frame->vector == 14) {
        print_page_fault_details(frame->error_code);
    }

    serial_puts("  RIP        : ");
    serial_put_hex64(frame->rip);
    serial_puts("  CS  : ");
    serial_put_hex64(frame->cs);
    serial_puts("\n  RFLAGS     : ");
    serial_put_hex64(frame->rflags);
    serial_puts("  CR3 : ");
    serial_put_hex64(read_cr3());
    serial_puts("\n  RAX        : ");
    serial_put_hex64(frame->rax);
    serial_puts("  RBX : ");
    serial_put_hex64(frame->rbx);
    serial_puts("\n  RCX        : ");
    serial_put_hex64(frame->rcx);
    serial_puts("  RDX : ");
    serial_put_hex64(frame->rdx);
    serial_puts("\n  RSI        : ");
    serial_put_hex64(frame->rsi);
    serial_puts("  RDI : ");
    serial_put_hex64(frame->rdi);
    serial_puts("\n  RBP        : ");
    serial_put_hex64(frame->rbp);
    serial_puts("  R8  : ");
    serial_put_hex64(frame->r8);
    serial_puts("\n[MinKernel] Halting CPU.\n");

    __asm__ volatile (
        "cli\n"
        "1: hlt\n"
        "jmp 1b\n"
    );
    __builtin_unreachable();
}
