#ifndef MIN_KERNEL_ARCH_X86_64_PIC_H
#define MIN_KERNEL_ARCH_X86_64_PIC_H

#include <stdint.h>

#define PIC_REMAP_OFFSET 32U

void pic_init(void);
void pic_send_eoi(uint8_t irq);
void pic_set_mask(uint8_t irq);
void pic_clear_mask(uint8_t irq);

#endif
