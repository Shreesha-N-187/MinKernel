#include <kernel/arch/x86_64/irq.h>
#include <kernel/arch/x86_64/lapic.h>
#include <kernel/arch/x86_64/pic.h>
#include <kernel/mm/pmm.h>
#include <kernel/mm/vmm.h>
#include <kernel/sched/sched.h>
#include <stddef.h>

#define IA32_APIC_BASE_MSR    0x1BU
#define IA32_APIC_BASE_ENABLE (1ULL << 11)
#define LAPIC_VIRT_BASE       0xFFFFB00000000000ULL

#define LAPIC_REG_ID          0x020U
#define LAPIC_REG_EOI         0x0B0U
#define LAPIC_REG_SVR         0x0F0U
#define LAPIC_REG_LVT_TIMER   0x320U
#define LAPIC_REG_TIMER_INIT  0x380U
#define LAPIC_REG_TIMER_CURR  0x390U
#define LAPIC_REG_TIMER_DIV   0x3E0U

#define LAPIC_SVR_ENABLE      0x100U
#define LAPIC_TIMER_PERIODIC  0x20000U
#define LAPIC_TIMER_MASKED    0x10000U

#define PIT_BASE_FREQ         1193182U
#define PIT_CH2_DATA          0x42U
#define PIT_COMMAND           0x43U
#define PIT_PORT_B            0x61U

static volatile uint32_t *lapic_mmio = NULL;
static bool lapic_enabled = false;
static volatile uint64_t apic_ticks = 0;
static uint32_t apic_hz = 100U;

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

static inline uint64_t rdmsr(uint32_t msr)
{
    uint32_t low = 0;
    uint32_t high = 0;
    __asm__ volatile ("rdmsr" : "=a"(low), "=d"(high) : "c"(msr));
    return ((uint64_t)high << 32) | low;
}

static inline void wrmsr(uint32_t msr, uint64_t val)
{
    __asm__ volatile ("wrmsr" : : "c"(msr), "a"((uint32_t)val), "d"((uint32_t)(val >> 32)));
}

static inline uint32_t lapic_read(uint32_t reg)
{
    return lapic_mmio[reg >> 2];
}

static inline void lapic_write(uint32_t reg, uint32_t val)
{
    lapic_mmio[reg >> 2] = val;
    (void)lapic_read(LAPIC_REG_ID);
}

static void lapic_timer_irq_handler(struct irq_frame *frame)
{
    (void)frame;
    apic_ticks++;
    sched_on_tick();
}

bool lapic_init(void)
{
    uint64_t apic_msr = rdmsr(IA32_APIC_BASE_MSR);
    uintptr_t apic_phys = (uintptr_t)(apic_msr & VMM_ADDR_MASK);
    if (apic_phys == 0) {
        return false;
    }

    /* Ensure hardware APIC global enable bit is set */
    if ((apic_msr & IA32_APIC_BASE_ENABLE) == 0) {
        wrmsr(IA32_APIC_BASE_MSR, apic_msr | IA32_APIC_BASE_ENABLE);
    }

    uintptr_t pml4 = vmm_kernel_pml4();
    if (!vmm_map_page(pml4, LAPIC_VIRT_BASE, apic_phys,
                      VMM_PRESENT | VMM_WRITABLE | VMM_CACHE_DISABLE | VMM_NO_EXECUTE)) {
        return false;
    }

    lapic_mmio = (volatile uint32_t *)LAPIC_VIRT_BASE;

    /* Mask all legacy 8259A PIC lines so only APIC drives timer interrupts */
    for (uint8_t irq = 0; irq < 16U; ++irq) {
        pic_set_mask(irq);
    }

    /* Enable Local APIC and set spurious interrupt vector to 0xFF */
    lapic_write(LAPIC_REG_SVR, LAPIC_SVR_ENABLE | 0xFFU);
    lapic_enabled = true;
    return true;
}

bool lapic_is_enabled(void)
{
    return lapic_enabled;
}

void lapic_eoi(void)
{
    if (lapic_enabled && lapic_mmio != NULL) {
        lapic_write(LAPIC_REG_EOI, 0U);
    }
}

static uint32_t calibrate_lapic_ticks_per_10ms(void)
{
    /* Use PIT Channel 2 one-shot gate (port 0x61) to measure 10 ms = 11932 PIT ticks */
    const uint16_t pit_10ms_ticks = (uint16_t)(PIT_BASE_FREQ / 100U);

    uint8_t port_b = inb(PIT_PORT_B);
    port_b = (uint8_t)((port_b & ~0x02U) | 0x01U); /* Gate high, speaker disabled */
    outb(PIT_PORT_B, port_b);

    /* Channel 2, lobyte/hibyte, mode 0 (interrupt on terminal count) */
    outb(PIT_COMMAND, 0xB0U);
    outb(PIT_CH2_DATA, (uint8_t)(pit_10ms_ticks & 0xFFU));
    outb(PIT_CH2_DATA, (uint8_t)((pit_10ms_ticks >> 8) & 0xFFU));

    /* Reset PIT Channel 2 counter by toggling gate low -> high */
    outb(PIT_PORT_B, (uint8_t)(port_b & ~0x01U));
    outb(PIT_PORT_B, port_b);

    /* Start APIC timer in masked one-shot mode with divide-by-16 */
    lapic_write(LAPIC_REG_TIMER_DIV, 0x3U);
    lapic_write(LAPIC_REG_LVT_TIMER, LAPIC_TIMER_MASKED | PIC_REMAP_OFFSET);
    lapic_write(LAPIC_REG_TIMER_INIT, 0xFFFFFFFFU);

    /* Wait until PIT Channel 2 output pin (bit 5 of port 0x61) goes high */
    while ((inb(PIT_PORT_B) & 0x20U) == 0) {
        __asm__ volatile ("pause");
    }

    uint32_t remaining = lapic_read(LAPIC_REG_TIMER_CURR);
    lapic_write(LAPIC_REG_LVT_TIMER, LAPIC_TIMER_MASKED);

    uint32_t elapsed = 0xFFFFFFFFU - remaining;
    return (elapsed > 0U) ? elapsed : 100000U;
}

void lapic_timer_init(uint32_t frequency_hz)
{
    if (!lapic_enabled) {
        return;
    }

    if (frequency_hz == 0U) {
        frequency_hz = 100U;
    }

    apic_hz = frequency_hz;
    apic_ticks = 0;

    uint32_t ticks_per_10ms = calibrate_lapic_ticks_per_10ms();
    uint32_t initial_count = (ticks_per_10ms * 100U) / frequency_hz;
    if (initial_count == 0U) {
        initial_count = 1U;
    }

    irq_register_handler(0U, lapic_timer_irq_handler);
    pic_set_mask(0U); /* Keep legacy PIC IRQ0 masked; APIC drives vector 32 */

    lapic_write(LAPIC_REG_TIMER_DIV, 0x3U);
    lapic_write(LAPIC_REG_LVT_TIMER, LAPIC_TIMER_PERIODIC | PIC_REMAP_OFFSET);
    lapic_write(LAPIC_REG_TIMER_INIT, initial_count);
}

uint64_t lapic_timer_ticks(void)
{
    return apic_ticks;
}

uint32_t lapic_timer_frequency(void)
{
    return apic_hz;
}

void lapic_sleep_ms(uint64_t ms)
{
    uint64_t target_ticks = (ms * apic_hz + 999ULL) / 1000ULL;
    if (target_ticks == 0) {
        target_ticks = 1;
    }
    uint64_t start = apic_ticks;
    while ((apic_ticks - start) < target_ticks) {
        __asm__ volatile ("hlt");
    }
}
