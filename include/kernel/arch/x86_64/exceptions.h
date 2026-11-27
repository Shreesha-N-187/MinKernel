#ifndef MIN_KERNEL_X86_64_EXCEPTIONS_H
#define MIN_KERNEL_X86_64_EXCEPTIONS_H

#include <stdbool.h>

bool idt_init_exceptions(void);
void x86_exceptions_init(void);


#endif
