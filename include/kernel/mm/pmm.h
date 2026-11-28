#ifndef MIN_KERNEL_MM_PMM_H
#define MIN_KERNEL_MM_PMM_H

#include <stdbool.h>
#include <stdint.h>
#include <limine.h>

#define PAGE_SIZE 4096ULL

bool pmm_init(const struct limine_memmap_response *mmap, uint64_t hhdm_offset);
uintptr_t pmm_alloc_frame(void);
void pmm_free_frame(uintptr_t phys_addr);
uint64_t pmm_total_frame_count(void);
uint64_t pmm_free_frame_count(void);

#endif
