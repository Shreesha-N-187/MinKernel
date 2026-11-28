#include <kernel/drivers/serial.h>
#include <stdint.h>

#define COM1_PORT 0x3F8

static inline void outb(uint16_t port, uint8_t val)
{
    __asm__ volatile ("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port)
{
    uint8_t ret;
    __asm__ volatile ("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

bool serial_init(void)
{
    outb(COM1_PORT + 1, 0x00); /* Disable interrupts */
    outb(COM1_PORT + 3, 0x80); /* Enable DLAB (set baud rate divisor) */
    outb(COM1_PORT + 0, 0x01); /* Divisor = 1 (115200 baud) low byte */
    outb(COM1_PORT + 1, 0x00); /* Divisor high byte */
    outb(COM1_PORT + 3, 0x03); /* 8 bits, no parity, one stop bit (8N1) */
    outb(COM1_PORT + 2, 0xC7); /* Enable FIFO, clear them, 14-byte threshold */
    outb(COM1_PORT + 4, 0x0B); /* IRQs enabled, RTS/DSR set */

    /* Loopback test to verify UART chip is functional */
    outb(COM1_PORT + 4, 0x1E);
    outb(COM1_PORT + 0, 0xAE);
    if (inb(COM1_PORT + 0) != 0xAE) {
        return false;
    }

    /* Set normal operation mode */
    outb(COM1_PORT + 4, 0x0F);
    return true;
}

static bool serial_tx_empty(void)
{
    return (inb(COM1_PORT + 5) & 0x20) != 0;
}

void serial_putc(char c)
{
    while (!serial_tx_empty()) {
        __asm__ volatile ("pause");
    }
    outb(COM1_PORT, (uint8_t)c);
}

void serial_puts(const char *str)
{
    if (!str) {
        return;
    }
    for (const char *p = str; *p != '\0'; ++p) {
        if (*p == '\n') {
            serial_putc('\r');
        }
        serial_putc(*p);
    }
}

bool serial_try_getc(char *out)
{
    if ((inb(COM1_PORT + 5) & 0x01) == 0) {
        return false;
    }
    if (out != 0) {
        *out = (char)inb(COM1_PORT);
    }
    return true;
}
