#include <stdint.h>
#include "kernel/arch/x86_64/exception_frame.h"
#include "kernel/drivers/serial.h"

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

__attribute__((noreturn))
void exception_dispatch(struct x86_64_exception_frame *frame)
{
    serial_puts("\n[MinKernel] FATAL CPU EXCEPTION\n");
    serial_puts("  Vector     : ");
    serial_put_hex64(frame->vector);
    serial_puts("\n  Error Code : ");
    serial_put_hex64(frame->error_code);
    serial_puts("\n  RIP        : ");
    serial_put_hex64(frame->rip);
    serial_puts("\n  CS         : ");
    serial_put_hex64(frame->cs);
    serial_puts("\n  RFLAGS     : ");
    serial_put_hex64(frame->rflags);
    serial_puts("\n[MinKernel] Halting CPU.\n");

    __asm__ volatile (
        "cli\n"
        "1: hlt\n"
        "jmp 1b\n"
    );
    __builtin_unreachable();
}
