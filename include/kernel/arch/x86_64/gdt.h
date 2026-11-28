#ifndef MIN_KERNEL_X86_64_GDT_H
#define MIN_KERNEL_X86_64_GDT_H

#include <stdint.h>

#define X86_64_KERNEL_CODE_SELECTOR 0x08
#define X86_64_KERNEL_DATA_SELECTOR 0x10
#define X86_64_USER_DATA_SELECTOR   0x1B
#define X86_64_USER_CODE_SELECTOR   0x23
#define X86_64_TSS_SELECTOR         0x28

#define GDT_ENTRIES 7

struct gdt_entry {
    uint16_t limit_low;
    uint16_t base_low;
    uint8_t base_middle;
    uint8_t access;
    uint8_t granularity;
    uint8_t base_high;
} __attribute__((packed));

struct gdt_tss_entry {
    uint16_t limit_low;
    uint16_t base_low;
    uint8_t base_middle;
    uint8_t access;
    uint8_t granularity;
    uint8_t base_high;
    uint32_t base_upper;
    uint32_t reserved;
} __attribute__((packed));

struct tss64 {
    uint32_t reserved0;
    uint64_t rsp0;
    uint64_t rsp1;
    uint64_t rsp2;
    uint64_t reserved1;
    uint64_t ist1;
    uint64_t ist2;
    uint64_t ist3;
    uint64_t ist4;
    uint64_t ist5;
    uint64_t ist6;
    uint64_t ist7;
    uint64_t reserved2;
    uint16_t reserved3;
    uint16_t iomap_base;
} __attribute__((packed));

struct gdtr {
    uint16_t limit;
    uint64_t base;
} __attribute__((packed));

_Static_assert(sizeof(struct gdt_entry) == 8, "GDT entry must be 8 bytes");
_Static_assert(sizeof(struct gdt_tss_entry) == 16, "64-bit TSS descriptor must be 16 bytes");
_Static_assert(sizeof(struct tss64) == 104, "64-bit TSS must be 104 bytes");
_Static_assert(sizeof(struct gdtr) == 10, "GDTR must be 10 bytes");

void gdt_init(void);
void tss_set_rsp0(uint64_t rsp0);

#endif
