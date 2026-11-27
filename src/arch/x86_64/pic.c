#include <kernel/arch/x86_64/pic.h>

#define PIC1_CMD  0x20U
#define PIC1_DATA 0x21U
#define PIC2_CMD  0xA0U
#define PIC2_DATA 0xA1U

#define PIC_EOI   0x20U

#define ICW1_ICW4 0x01U
#define ICW1_INIT 0x10U
#define ICW4_8086 0x01U

static inline void outb(uint16_t port, uint8_t val)
{
    __asm__ volatile ("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port)
{
    uint8_t val;
    __asm__ volatile ("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}

static inline void io_wait(void)
{
    outb(0x80U, 0U);
}

void pic_init(void)
{
    /* Start initialization sequence (cascade mode) */
    outb(PIC1_CMD, ICW1_INIT | ICW1_ICW4);
    io_wait();
    outb(PIC2_CMD, ICW1_INIT | ICW1_ICW4);
    io_wait();

    /* Remap Master PIC to vectors 32..39 and Slave PIC to vectors 40..47 */
    outb(PIC1_DATA, PIC_REMAP_OFFSET);
    io_wait();
    outb(PIC2_DATA, PIC_REMAP_OFFSET + 8U);
    io_wait();

    /* Tell Master PIC there is a Slave PIC at IRQ2 (0000 0100) */
    outb(PIC1_DATA, 4U);
    io_wait();
    /* Tell Slave PIC its cascade identity (0000 0010) */
    outb(PIC2_DATA, 2U);
    io_wait();

    /* Set 8086/88 mode */
    outb(PIC1_DATA, ICW4_8086);
    io_wait();
    outb(PIC2_DATA, ICW4_8086);
    io_wait();

    /* Mask all IRQs initially except IRQ2 (cascade line to Slave PIC) */
    outb(PIC1_DATA, 0xFBU);
    outb(PIC2_DATA, 0xFFU);
}

void pic_send_eoi(uint8_t irq)
{
    if (irq >= 8U) {
        outb(PIC2_CMD, PIC_EOI);
    }
    outb(PIC1_CMD, PIC_EOI);
}

void pic_set_mask(uint8_t irq)
{
    uint16_t port = (irq < 8U) ? PIC1_DATA : PIC2_DATA;
    uint8_t line = (uint8_t)(irq & 7U);
    uint8_t value = (uint8_t)(inb(port) | (1U << line));
    outb(port, value);
}

void pic_clear_mask(uint8_t irq)
{
    uint16_t port = (irq < 8U) ? PIC1_DATA : PIC2_DATA;
    uint8_t line = (uint8_t)(irq & 7U);
    uint8_t value = (uint8_t)(inb(port) & ~(1U << line));
    outb(port, value);
}
