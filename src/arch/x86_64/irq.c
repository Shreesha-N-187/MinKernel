#include <kernel/arch/x86_64/gdt.h>
#include <kernel/arch/x86_64/idt.h>
#include <kernel/arch/x86_64/irq.h>
#include <kernel/arch/x86_64/lapic.h>
#include <kernel/arch/x86_64/pic.h>
#include <stddef.h>

extern struct idt_entry idt[IDT_ENTRIES];

#define DECLARE_IRQ(n) extern void x86_irq_##n(void)
DECLARE_IRQ(0);
DECLARE_IRQ(1);
DECLARE_IRQ(2);
DECLARE_IRQ(3);
DECLARE_IRQ(4);
DECLARE_IRQ(5);
DECLARE_IRQ(6);
DECLARE_IRQ(7);
DECLARE_IRQ(8);
DECLARE_IRQ(9);
DECLARE_IRQ(10);
DECLARE_IRQ(11);
DECLARE_IRQ(12);
DECLARE_IRQ(13);
DECLARE_IRQ(14);
DECLARE_IRQ(15);
#undef DECLARE_IRQ

static void (*const irq_stubs[IRQ_COUNT])(void) = {
    x86_irq_0,  x86_irq_1,  x86_irq_2,  x86_irq_3,
    x86_irq_4,  x86_irq_5,  x86_irq_6,  x86_irq_7,
    x86_irq_8,  x86_irq_9,  x86_irq_10, x86_irq_11,
    x86_irq_12, x86_irq_13, x86_irq_14, x86_irq_15
};

static irq_handler_t irq_handlers[IRQ_COUNT] = { NULL };

bool irq_init(void)
{
    pic_init();

    for (uint8_t i = 0; i < IRQ_COUNT; ++i) {
        if (!idt_set_gate(&idt[PIC_REMAP_OFFSET + i], (uintptr_t)irq_stubs[i],
                          X86_64_KERNEL_CODE_SELECTOR, 0, IDT_GATE_INTERRUPT)) {
            return false;
        }
    }

    return true;
}

void irq_register_handler(uint8_t irq, irq_handler_t handler)
{
    if (irq < IRQ_COUNT) {
        irq_handlers[irq] = handler;
        if (!(irq == 0U && lapic_is_enabled())) {
            pic_clear_mask(irq);
        }
    }
}

void irq_unregister_handler(uint8_t irq)
{
    if (irq < IRQ_COUNT) {
        pic_set_mask(irq);
        irq_handlers[irq] = NULL;
    }
}

void irq_dispatch(struct irq_frame *frame)
{
    if (frame == NULL || frame->vector < PIC_REMAP_OFFSET) {
        return;
    }

    uint8_t irq = (uint8_t)(frame->vector - PIC_REMAP_OFFSET);

    /* Acknowledge EOI before handler so timer-driven context switches do not block future ticks */
    if (irq == 0U && lapic_is_enabled()) {
        lapic_eoi();
    } else if (irq < IRQ_COUNT) {
        pic_send_eoi(irq);
    }

    if (irq < IRQ_COUNT && irq_handlers[irq] != NULL) {
        irq_handlers[irq](frame);
    }
}
