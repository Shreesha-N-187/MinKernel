#ifndef MIN_KERNEL_DRIVERS_SERIAL_H
#define MIN_KERNEL_DRIVERS_SERIAL_H

#include <stdbool.h>

bool serial_init(void);
void serial_putc(char c);
void serial_puts(const char *str);
bool serial_try_getc(char *out);

#endif
