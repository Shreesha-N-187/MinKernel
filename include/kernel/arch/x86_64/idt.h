#ifndef MIN_KERNEL_IDT_H
#define MIN_KERNEL_IDT_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#define IDT_ENTRIES              256
#define IDT_CPU_EXCEPTION_COUNT   32

#define IDT_GATE_INTERRUPT       0x8E
#define IDT_GATE_TRAP           0x8F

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

bool idt_set_gate(
    struct idt_entry *entry,
    uintptr_t handler,
    uint16_t selector,
    uint8_t ist,
    uint8_t type_attributes
);

#endif
