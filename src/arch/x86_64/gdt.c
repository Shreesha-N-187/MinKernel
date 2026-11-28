#include "kernel/arch/x86_64/gdt.h"

extern void gdt_reload_segments(void);

static struct gdt_entry gdt[GDT_ENTRIES];
static struct tss64 kernel_tss;

static void gdt_set_entry(
    struct gdt_entry *entry,
    uint32_t base,
    uint32_t limit,
    uint8_t access,
    uint8_t granularity
)
{
    entry->limit_low = (uint16_t)(limit & 0xFFFF);
    entry->base_low = (uint16_t)(base & 0xFFFF);
    entry->base_middle = (uint8_t)((base >> 16) & 0xFF);
    entry->access = access;
    entry->granularity = (uint8_t)(((limit >> 16) & 0x0F) |
                                   (granularity & 0xF0));
    entry->base_high = (uint8_t)((base >> 24) & 0xFF);
}

static void gdt_set_tss(struct gdt_tss_entry *tss_desc, uint64_t base, uint32_t limit)
{
    tss_desc->limit_low = (uint16_t)(limit & 0xFFFF);
    tss_desc->base_low = (uint16_t)(base & 0xFFFF);
    tss_desc->base_middle = (uint8_t)((base >> 16) & 0xFF);
    tss_desc->access = 0x89; /* Present, Ring 0, Available 64-bit TSS */
    tss_desc->granularity = (uint8_t)((limit >> 16) & 0x0F);
    tss_desc->base_high = (uint8_t)((base >> 24) & 0xFF);
    tss_desc->base_upper = (uint32_t)(base >> 32);
    tss_desc->reserved = 0;
}

void tss_set_rsp0(uint64_t rsp0)
{
    kernel_tss.rsp0 = rsp0;
}

void gdt_init(void)
{
    uint8_t *tss_bytes = (uint8_t *)&kernel_tss;
    for (uint32_t i = 0; i < sizeof(kernel_tss); ++i) {
        tss_bytes[i] = 0;
    }
    kernel_tss.iomap_base = sizeof(kernel_tss);

    /* 0x00: Null descriptor */
    gdt_set_entry(&gdt[0], 0, 0, 0, 0);
    /* 0x08: Kernel 64-bit Code (Ring 0) */
    gdt_set_entry(&gdt[1], 0, 0, 0x9A, 0x20);
    /* 0x10: Kernel Data (Ring 0) */
    gdt_set_entry(&gdt[2], 0, 0, 0x92, 0x00);
    /* 0x18 (0x1B): User Data (Ring 3) — placed before User Code for sysretq */
    gdt_set_entry(&gdt[3], 0, 0, 0xF2, 0x00);
    /* 0x20 (0x23): User 64-bit Code (Ring 3) */
    gdt_set_entry(&gdt[4], 0, 0, 0xFA, 0x20);
    /* 0x28..0x37: 64-bit TSS (occupies 2 GDT slots = 16 bytes) */
    gdt_set_tss((struct gdt_tss_entry *)&gdt[5],
                (uint64_t)(uintptr_t)&kernel_tss,
                sizeof(kernel_tss) - 1);

    struct gdtr gdtr_descriptor = {
        .limit = (uint16_t)(sizeof(gdt) - 1),
        .base = (uint64_t)(uintptr_t)gdt
    };

    __asm__ volatile ("lgdt %0" : : "m"(gdtr_descriptor));
    gdt_reload_segments();
    __asm__ volatile ("ltr %0" : : "r"((uint16_t)X86_64_TSS_SELECTOR));
}
