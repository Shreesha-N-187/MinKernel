#ifndef MIN_KERNEL_MM_VMM_H
#define MIN_KERNEL_MM_VMM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <limine.h>

#define VMM_PRESENT       (1ULL << 0)
#define VMM_WRITABLE      (1ULL << 1)
#define VMM_USER          (1ULL << 2)
#define VMM_WRITE_THROUGH (1ULL << 3)
#define VMM_CACHE_DISABLE (1ULL << 4)
#define VMM_HUGE_PAGE     (1ULL << 7)
#define VMM_GLOBAL        (1ULL << 8)
#define VMM_NO_EXECUTE    (1ULL << 63)

#define VMM_ADDR_MASK     0x000FFFFFFFFFF000ULL

bool vmm_init(
    const struct limine_memmap_response *mmap,
    const struct limine_executable_address_response *exec_addr,
    uint64_t hhdm_offset
);

uintptr_t vmm_kernel_pml4(void);
void vmm_switch_pml4(uintptr_t pml4_phys);
uintptr_t vmm_create_user_pml4(void);
void vmm_destroy_user_pml4(uintptr_t user_pml4_phys);

bool vmm_map_page(uintptr_t pml4_phys, uintptr_t virt, uintptr_t phys, uint64_t flags);
uintptr_t vmm_unmap_page(uintptr_t pml4_phys, uintptr_t virt);
uintptr_t vmm_virt_to_phys(uintptr_t pml4_phys, uintptr_t virt);
bool vmm_range_accessible(uintptr_t pml4_phys, uintptr_t virt, size_t len, bool require_write);

#endif
