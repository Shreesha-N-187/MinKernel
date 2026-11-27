#include "kernel/arch/x86_64/idt.h"
#include "kernel/arch/x86_64/exceptions.h"
#include "kernel/arch/x86_64/gdt.h"

extern struct idt_entry idt[IDT_ENTRIES];

#define DECLARE_EXCEPTION(n) extern void x86_exception_##n(void)
DECLARE_EXCEPTION(0);
DECLARE_EXCEPTION(1);
DECLARE_EXCEPTION(2);
DECLARE_EXCEPTION(3);
DECLARE_EXCEPTION(4);
DECLARE_EXCEPTION(5);
DECLARE_EXCEPTION(6);
DECLARE_EXCEPTION(7);
DECLARE_EXCEPTION(8);
DECLARE_EXCEPTION(9);
DECLARE_EXCEPTION(10);
DECLARE_EXCEPTION(11);
DECLARE_EXCEPTION(12);
DECLARE_EXCEPTION(13);
DECLARE_EXCEPTION(14);
DECLARE_EXCEPTION(15);
DECLARE_EXCEPTION(16);
DECLARE_EXCEPTION(17);
DECLARE_EXCEPTION(18);
DECLARE_EXCEPTION(19);
DECLARE_EXCEPTION(20);
DECLARE_EXCEPTION(21);
DECLARE_EXCEPTION(22);
DECLARE_EXCEPTION(23);
DECLARE_EXCEPTION(24);
DECLARE_EXCEPTION(25);
DECLARE_EXCEPTION(26);
DECLARE_EXCEPTION(27);
DECLARE_EXCEPTION(28);
DECLARE_EXCEPTION(29);
DECLARE_EXCEPTION(30);
DECLARE_EXCEPTION(31);

#undef DECLARE_EXCEPTION

static void (*const exception_handlers[IDT_CPU_EXCEPTION_COUNT])(void) = {
    x86_exception_0,  x86_exception_1,  x86_exception_2,  x86_exception_3,
    x86_exception_4,  x86_exception_5,  x86_exception_6,  x86_exception_7,
    x86_exception_8,  x86_exception_9,  x86_exception_10, x86_exception_11,
    x86_exception_12, x86_exception_13, x86_exception_14, x86_exception_15,
    x86_exception_16, x86_exception_17, x86_exception_18, x86_exception_19,
    x86_exception_20, x86_exception_21, x86_exception_22, x86_exception_23,
    x86_exception_24, x86_exception_25, x86_exception_26, x86_exception_27,
    x86_exception_28, x86_exception_29, x86_exception_30, x86_exception_31
};

bool idt_init_exceptions(void)
{
    for (unsigned int i = 0; i < IDT_CPU_EXCEPTION_COUNT; ++i) {
        if (!idt_set_gate(&idt[i], (uintptr_t)exception_handlers[i],
                          X86_64_KERNEL_CODE_SELECTOR, 0, IDT_GATE_INTERRUPT)) {
            return false;
        }
    }

    return true;
}

void x86_exceptions_init(void)
{
    if (!idt_init_exceptions()) {
        __asm__ volatile ("cli");
        for (;;) {
            __asm__ volatile ("hlt");
        }
    }

    idt_load();
}
