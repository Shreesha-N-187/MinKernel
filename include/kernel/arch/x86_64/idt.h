#ifndef MIN_KERNEL_IDT_H
#define MIN_KERNEL_IDT_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define IDT_ENTRIES              256
#define IDT_CPU_EXCEPTION_COUNT   32

#define IDT_GATE_INTERRUPT       0x8E
#define IDT_GATE_TRAP           0x8F

enum x86_exception_vector {
    EXCEPTION_DIVIDE_ERROR        = 0,
    EXCEPTION_DEBUG              = 1,
    EXCEPTION_NMI                = 2,
    EXCEPTION_BREAKPOINT         = 3,
    EXCEPTION_OVERFLOW           = 4,
    EXCEPTION_BOUND_RANGE         = 5,
    EXCEPTION_INVALID_OPCODE     = 6,
    EXCEPTION_DEVICE_NOT_AVAIL   = 7,
    EXCEPTION_DOUBLE_FAULT       = 8,
    EXCEPTION_RESERVED_9= 9,
    EXCEPTION_INVALID_TSS        = 10,
    EXCEPTION_SEGMENT_NOT_PRESENT= 11,
    EXCEPTION_STACK_SEGMENT_FAULT= 12,
    EXCEPTION_GENERAL_PROTECTION  = 13,
    EXCEPTION_PAGE_FAULT         = 14,
    EXCEPTION_RESERVED_15        = 15,
    EXCEPTION_X87_FLOATING_POINT= 16,
    EXCEPTION_ALIGNMENT_CHECK    = 17,
    EXCEPTION_MACHINE_CHECK      = 18,
    EXCEPTION_SIMD              = 19,
    EXCEPTION_VIRTUALIZATION      = 20,
    EXCEPTION_CONTROL_PROTECTION  = 21,
    EXCEPTION_RESERVED_22        = 22,
    EXCEPTION_RESERVED_23        = 23,
    EXCEPTION_RESERVED_24        = 24,
    EXCEPTION_RESERVED_25        = 25,
    EXCEPTION_RESERVED_26        = 26,
    EXCEPTION_RESERVED_27        = 27,
    EXCEPTION_HYPERVISOR_INJECTION= 28,
    EXCEPTION_VMM_COMMUNICATION  = 29,
    EXCEPTION_SECURITY           = 30,
    EXCEPTION_RESERVED_31        = 31
};


struct idt_entry {
    uint16_t offset_low;
    uint16_t selector;
    uint8_t  ist;
    uint8_t  type_attributes;
    uint16_t offset_middle;
    uint32_t offset_high;
    uint32_t reserved;
} __attribute__((packed));

struct idtr {
    uint16_t limit;
    uint64_t base;
} __attribute__((packed));

_Static_assert(sizeof(struct idt_entry) == 16,
               "IDT entry must be exactly 16 bytes");

_Static_assert(sizeof(struct idtr) == 10,
               "IDTR must be exactly 10 bytes");

_Static_assert(offsetof(struct idt_entry, offset_low) == 0,
               "Incorrect IDT offset_low layout");

_Static_assert(offsetof(struct idt_entry, selector) == 2,
               "Incorrect IDT selector layout");

_Static_assert(offsetof(struct idt_entry, ist) == 4,
               "Incorrect IDT IST layout");

_Static_assert(offsetof(struct idt_entry, type_attributes) == 5,
               "Incorrect IDT attributes layout");

_Static_assert(offsetof(struct idt_entry, offset_middle) == 6,
               "Incorrect IDT offset_middle layout");

_Static_assert(offsetof(struct idt_entry, offset_high) == 8,
               "Incorrect IDT offset_high layout");

_Static_assert(offsetof(struct idt_entry, reserved) == 12,
               "Incorrect IDT reserved layout");

void idt_load(void);

bool idt_set_gate(
    struct idt_entry *entry,
    uintptr_t handler,
    uint16_t selector,
    uint8_t ist,
    uint8_t type_attributes
);



#endif
