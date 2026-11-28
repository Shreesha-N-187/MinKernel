#include "kernel/arch/x86_64/idt.h"
struct idt_entry idt[IDT_ENTRIES];
bool idt_set_gate(
    struct idt_entry *entry,
    uintptr_t handler,
    uint16_t selector,
    uint8_t ist,
    uint8_t type_attributes
)
{
    if (entry == NULL)
        return false;

    if (ist > 7)
        return false;

    entry->offset_low = (uint16_t)(handler & 0xFFFF);
    entry->selector = selector;
    entry->ist = (uint8_t)(ist & 0x07);
    entry->type_attributes = type_attributes;
    entry->offset_middle = (uint16_t)((handler >> 16) & 0xFFFF);
    entry->offset_high = (uint32_t)(handler >> 32);
    entry->reserved = 0;

    return true;
}

void idt_load(void)
{
    struct idtr idtr_descriptor = {
        .limit = (uint16_t)(sizeof(idt) - 1),
        .base = (uint64_t)(uintptr_t)idt
    };

    __asm__ volatile ("lidt %0" : : "m"(idtr_descriptor));
}
