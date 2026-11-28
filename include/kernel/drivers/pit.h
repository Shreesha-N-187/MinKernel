#ifndef MIN_KERNEL_DRIVERS_PIT_H
#define MIN_KERNEL_DRIVERS_PIT_H

#include <stdint.h>

void pit_init(uint32_t frequency_hz);
uint64_t pit_ticks(void);
uint32_t pit_frequency(void);
void pit_sleep_ms(uint64_t ms);

#endif
