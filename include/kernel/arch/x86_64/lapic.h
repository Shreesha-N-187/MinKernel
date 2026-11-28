#ifndef MIN_KERNEL_ARCH_X86_64_LAPIC_H
#define MIN_KERNEL_ARCH_X86_64_LAPIC_H

#include <stdbool.h>
#include <stdint.h>

bool lapic_init(void);
bool lapic_is_enabled(void);
void lapic_eoi(void);

void lapic_timer_init(uint32_t frequency_hz);
uint64_t lapic_timer_ticks(void);
uint32_t lapic_timer_frequency(void);
void lapic_sleep_ms(uint64_t ms);

#endif
