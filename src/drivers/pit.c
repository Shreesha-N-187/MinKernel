#include <kernel/arch/x86_64/irq.h>
#include <kernel/drivers/pit.h>
#include <stddef.h>

#define PIT_BASE_FREQ 1193182U
#define PIT_CH0_DATA  0x40U
#define PIT_COMMAND   0x43U
#define PIT_CMD_CH0_LOHI_RATE 0x36U

static volatile uint64_t tick_count = 0;
static uint32_t active_hz = 100U;

static inline void outb(uint16_t port, uint8_t val)
{
    __asm__ volatile ("outb %0, %1" : : "a"(val), "Nd"(port));
}

static void pit_irq_handler(struct irq_frame *frame)
{
    (void)frame;
    tick_count++;
}

void pit_init(uint32_t frequency_hz)
{
    if (frequency_hz == 0U) {
        frequency_hz = 100U;
    }

    uint32_t divisor = PIT_BASE_FREQ / frequency_hz;
    if (divisor == 0U) {
        divisor = 1U;
    } else if (divisor > 0xFFFFU) {
        divisor = 0xFFFFU;
    }

    active_hz = PIT_BASE_FREQ / divisor;
    tick_count = 0;

    outb(PIT_COMMAND, PIT_CMD_CH0_LOHI_RATE);
    outb(PIT_CH0_DATA, (uint8_t)(divisor & 0xFFU));
    outb(PIT_CH0_DATA, (uint8_t)((divisor >> 8) & 0xFFU));

    irq_register_handler(0U, pit_irq_handler);
}

uint64_t pit_ticks(void)
{
    return tick_count;
}

uint32_t pit_frequency(void)
{
    return active_hz;
}

void pit_sleep_ms(uint64_t ms)
{
    uint64_t target_ticks = (ms * active_hz + 999ULL) / 1000ULL;
    if (target_ticks == 0) {
        target_ticks = 1;
    }
    uint64_t start = tick_count;
    while ((tick_count - start) < target_ticks) {
        __asm__ volatile ("hlt");
    }
}
