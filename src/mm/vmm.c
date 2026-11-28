#include <kernel/mm/pmm.h>
#include <kernel/mm/vmm.h>
#include <stddef.h>
#include <stdint.h>

extern char __requests_start[];
extern char __requests_end[];
extern char __text_start[];
extern char __text_end[];
extern char __rodata_start[];
extern char __rodata_end[];
extern char __data_start[];
extern char __data_end[];

static uint64_t g_hhdm_offset = 0;
static uintptr_t g_kernel_pml4 = 0;
static uint64_t g_demand_fault_count = 0;

static inline uint64_t align_up(uint64_t val, uint64_t align)
{
    return (val + align - 1ULL) & ~(align - 1ULL);
}

static inline uint64_t align_down(uint64_t val, uint64_t align)
{
    return val & ~(align - 1ULL);
}

static inline uint64_t *phys_to_table(uintptr_t phys)
{
    return (uint64_t *)(phys + g_hhdm_offset);
}

static void zero_page_phys(uintptr_t phys)
{
    uint64_t *ptr = phys_to_table(phys);
    for (size_t i = 0; i < PAGE_SIZE / sizeof(uint64_t); ++i) {
        ptr[i] = 0;
    }
}

static void enable_nxe(void)
{
    uint32_t low = 0;
    uint32_t high = 0;
    const uint32_t ia32_efer_msr = 0xC0000080U;
    __asm__ volatile ("rdmsr" : "=a"(low), "=d"(high) : "c"(ia32_efer_msr));
    low |= (1U << 11); /* IA32_EFER.NXE */
    __asm__ volatile ("wrmsr" : : "c"(ia32_efer_msr), "a"(low), "d"(high));
}

static inline void invlpg(uintptr_t virt)
{
    __asm__ volatile ("invlpg (%0)" : : "r"(virt) : "memory");
}

static uint64_t *get_or_create_next_table(uint64_t *table, size_t index, bool user_accessible)
{
    uint64_t entry = table[index];
    if ((entry & VMM_PRESENT) == 0) {
        uintptr_t new_phys = pmm_alloc_frame();
        if (new_phys == 0) {
            return NULL;
        }
        zero_page_phys(new_phys);
        uint64_t dir_flags = VMM_PRESENT | VMM_WRITABLE | (user_accessible ? VMM_USER : 0ULL);
        table[index] = (new_phys & VMM_ADDR_MASK) | dir_flags;
        return phys_to_table(new_phys);
    }

    if ((entry & VMM_HUGE_PAGE) != 0) {
        return NULL;
    }

    if (user_accessible && (entry & VMM_USER) == 0) {
        table[index] |= VMM_USER;
    }

    return phys_to_table(entry & VMM_ADDR_MASK);
}

bool vmm_map_page(uintptr_t pml4_phys, uintptr_t virt, uintptr_t phys, uint64_t flags)
{
    if (pml4_phys == 0 || (virt & (PAGE_SIZE - 1ULL)) != 0 || (phys & (PAGE_SIZE - 1ULL)) != 0) {
        return false;
    }

    size_t pml4_idx = (virt >> 39) & 0x1FFU;
    size_t pdpt_idx = (virt >> 30) & 0x1FFU;
    size_t pd_idx   = (virt >> 21) & 0x1FFU;
    size_t pt_idx   = (virt >> 12) & 0x1FFU;

    bool is_user = (flags & VMM_USER) != 0;

    uint64_t *pml4 = phys_to_table(pml4_phys);
    uint64_t *pdpt = get_or_create_next_table(pml4, pml4_idx, is_user);
    if (pdpt == NULL) {
        return false;
    }

    uint64_t *pd = get_or_create_next_table(pdpt, pdpt_idx, is_user);
    if (pd == NULL) {
        return false;
    }

    uint64_t *pt = get_or_create_next_table(pd, pd_idx, is_user);
    if (pt == NULL) {
        return false;
    }

    pt[pt_idx] = (phys & VMM_ADDR_MASK) | (flags | VMM_PRESENT);
    invlpg(virt);
    return true;
}

uintptr_t vmm_unmap_page(uintptr_t pml4_phys, uintptr_t virt)
{
    if (pml4_phys == 0 || (virt & (PAGE_SIZE - 1ULL)) != 0) {
        return 0;
    }

    size_t pml4_idx = (virt >> 39) & 0x1FFU;
    size_t pdpt_idx = (virt >> 30) & 0x1FFU;
    size_t pd_idx   = (virt >> 21) & 0x1FFU;
    size_t pt_idx   = (virt >> 12) & 0x1FFU;

    uint64_t *pml4 = phys_to_table(pml4_phys);
    if ((pml4[pml4_idx] & VMM_PRESENT) == 0) {
        return 0;
    }

    uint64_t *pdpt = phys_to_table(pml4[pml4_idx] & VMM_ADDR_MASK);
    if ((pdpt[pdpt_idx] & VMM_PRESENT) == 0 || (pdpt[pdpt_idx] & VMM_HUGE_PAGE) != 0) {
        return 0;
    }

    uint64_t *pd = phys_to_table(pdpt[pdpt_idx] & VMM_ADDR_MASK);
    if ((pd[pd_idx] & VMM_PRESENT) == 0 || (pd[pd_idx] & VMM_HUGE_PAGE) != 0) {
        return 0;
    }

    uint64_t *pt = phys_to_table(pd[pd_idx] & VMM_ADDR_MASK);
    uint64_t pte = pt[pt_idx];
    if ((pte & VMM_PRESENT) == 0) {
        return 0;
    }

    pt[pt_idx] = 0;
    invlpg(virt);
    return (uintptr_t)(pte & VMM_ADDR_MASK);
}

uintptr_t vmm_virt_to_phys(uintptr_t pml4_phys, uintptr_t virt)
{
    if (pml4_phys == 0) {
        return 0;
    }

    size_t pml4_idx = (virt >> 39) & 0x1FFU;
    size_t pdpt_idx = (virt >> 30) & 0x1FFU;
    size_t pd_idx   = (virt >> 21) & 0x1FFU;
    size_t pt_idx   = (virt >> 12) & 0x1FFU;
    uintptr_t offset = virt & (PAGE_SIZE - 1ULL);

    uint64_t *pml4 = phys_to_table(pml4_phys);
    if ((pml4[pml4_idx] & VMM_PRESENT) == 0) {
        return 0;
    }

    uint64_t *pdpt = phys_to_table(pml4[pml4_idx] & VMM_ADDR_MASK);
    uint64_t pdpte = pdpt[pdpt_idx];
    if ((pdpte & VMM_PRESENT) == 0) {
        return 0;
    }
    if ((pdpte & VMM_HUGE_PAGE) != 0) {
        return (uintptr_t)((pdpte & 0x000FFFFFC0000000ULL) | (virt & 0x3FFFFFFFULL));
    }

    uint64_t *pd = phys_to_table(pdpte & VMM_ADDR_MASK);
    uint64_t pde = pd[pd_idx];
    if ((pde & VMM_PRESENT) == 0) {
        return 0;
    }
    if ((pde & VMM_HUGE_PAGE) != 0) {
        return (uintptr_t)((pde & 0x000FFFFFFFE00000ULL) | (virt & 0x1FFFFFULL));
    }

    uint64_t *pt = phys_to_table(pde & VMM_ADDR_MASK);
    uint64_t pte = pt[pt_idx];
    if ((pte & VMM_PRESENT) == 0) {
        return 0;
    }

    return (uintptr_t)((pte & VMM_ADDR_MASK) | offset);
}

static bool map_kernel_section(
    uintptr_t pml4_phys,
    uintptr_t virt_start,
    uintptr_t virt_end,
    uintptr_t kernel_phys_base,
    uintptr_t kernel_virt_base,
    uint64_t flags
)
{
    uintptr_t start = (uintptr_t)align_down(virt_start, PAGE_SIZE);
    uintptr_t end = (uintptr_t)align_up(virt_end, PAGE_SIZE);

    for (uintptr_t v = start; v < end; v += PAGE_SIZE) {
        uintptr_t p = kernel_phys_base + (v - kernel_virt_base);
        if (!vmm_map_page(pml4_phys, v, p, flags)) {
            return false;
        }
    }
    return true;
}

bool vmm_init(
    const struct limine_memmap_response *mmap,
    const struct limine_executable_address_response *exec_addr,
    uint64_t hhdm_offset
)
{
    if (mmap == NULL || exec_addr == NULL || hhdm_offset == 0) {
        return false;
    }

    g_hhdm_offset = hhdm_offset;
    enable_nxe();

    uintptr_t pml4_phys = pmm_alloc_frame();
    if (pml4_phys == 0) {
        return false;
    }
    zero_page_phys(pml4_phys);

    /* 1. Map all Limine memory map regions into the HHDM */
    for (uint64_t i = 0; i < mmap->entry_count; ++i) {
        const struct limine_memmap_entry *entry = mmap->entries[i];
        /* Skip high PCIe ECAM/MMIO holes above 64 GiB that aren't RAM/FB */
        if (entry->type == LIMINE_MEMMAP_RESERVED && entry->base >= 0x100000000ULL) {
            continue;
        }
        uintptr_t start = (uintptr_t)align_down(entry->base, PAGE_SIZE);
        uintptr_t end = (uintptr_t)align_up(entry->base + entry->length, PAGE_SIZE);
        for (uintptr_t p = start; p < end; p += PAGE_SIZE) {
            if (!vmm_map_page(pml4_phys, p + hhdm_offset, p, VMM_PRESENT | VMM_WRITABLE | VMM_NO_EXECUTE)) {
                return false;
            }
        }
    }

    /* 2. Map MinKernel ELF sections with strict W^X permissions */
    uintptr_t k_phys = (uintptr_t)exec_addr->physical_base;
    uintptr_t k_virt = (uintptr_t)exec_addr->virtual_base;

    if (!map_kernel_section(pml4_phys, (uintptr_t)__requests_start, (uintptr_t)__requests_end,
                            k_phys, k_virt, VMM_PRESENT | VMM_NO_EXECUTE)) {
        return false;
    }
    if (!map_kernel_section(pml4_phys, (uintptr_t)__text_start, (uintptr_t)__text_end,
                            k_phys, k_virt, VMM_PRESENT)) {
        return false;
    }
    if (!map_kernel_section(pml4_phys, (uintptr_t)__rodata_start, (uintptr_t)__rodata_end,
                            k_phys, k_virt, VMM_PRESENT | VMM_NO_EXECUTE)) {
        return false;
    }
    if (!map_kernel_section(pml4_phys, (uintptr_t)__data_start, (uintptr_t)__data_end,
                            k_phys, k_virt, VMM_PRESENT | VMM_WRITABLE | VMM_NO_EXECUTE)) {
        return false;
    }

    g_kernel_pml4 = pml4_phys;
    vmm_switch_pml4(g_kernel_pml4);
    return true;
}

uintptr_t vmm_kernel_pml4(void)
{
    return g_kernel_pml4;
}

void vmm_switch_pml4(uintptr_t pml4_phys)
{
    __asm__ volatile ("mov %0, %%cr3" : : "r"(pml4_phys) : "memory");
}

uintptr_t vmm_create_user_pml4(void)
{
    if (g_kernel_pml4 == 0) {
        return 0;
    }

    uintptr_t user_pml4 = pmm_alloc_frame();
    if (user_pml4 == 0) {
        return 0;
    }
    zero_page_phys(user_pml4);

    uint64_t *dst = phys_to_table(user_pml4);
    const uint64_t *src = phys_to_table(g_kernel_pml4);

    /* Share upper-half kernel address space (indices 256..511); keep lower half private */
    for (size_t i = 256; i < 512; ++i) {
        dst[i] = src[i];
    }

    return user_pml4;
}

void vmm_destroy_user_pml4(uintptr_t user_pml4_phys)
{
    if (user_pml4_phys == 0 || user_pml4_phys == g_kernel_pml4) {
        return;
    }

    uint64_t *pml4 = phys_to_table(user_pml4_phys);

    /* Free all lower-half user page-table hierarchy frames (indices 0..255) */
    for (size_t i = 0; i < 256; ++i) {
        if ((pml4[i] & VMM_PRESENT) == 0) {
            continue;
        }
        uintptr_t pdpt_phys = (uintptr_t)(pml4[i] & VMM_ADDR_MASK);
        uint64_t *pdpt = phys_to_table(pdpt_phys);

        for (size_t j = 0; j < 512; ++j) {
            if ((pdpt[j] & VMM_PRESENT) == 0 || (pdpt[j] & VMM_HUGE_PAGE) != 0) {
                continue;
            }
            uintptr_t pd_phys = (uintptr_t)(pdpt[j] & VMM_ADDR_MASK);
            uint64_t *pd = phys_to_table(pd_phys);

            for (size_t k = 0; k < 512; ++k) {
                if ((pd[k] & VMM_PRESENT) == 0 || (pd[k] & VMM_HUGE_PAGE) != 0) {
                    continue;
                }
                uintptr_t pt_phys = (uintptr_t)(pd[k] & VMM_ADDR_MASK);
                uint64_t *pt = phys_to_table(pt_phys);
                for (size_t l = 0; l < 512; ++l) {
                    if ((pt[l] & (VMM_PRESENT | VMM_OWNED)) == (VMM_PRESENT | VMM_OWNED)) {
                        pmm_free_frame((uintptr_t)(pt[l] & VMM_ADDR_MASK));
                    }
                }
                pmm_free_frame(pt_phys);
            }
            pmm_free_frame(pd_phys);
        }
        pmm_free_frame(pdpt_phys);
    }

    pmm_free_frame(user_pml4_phys);
}


bool vmm_mark_demand_page(uintptr_t pml4_phys, uintptr_t virt, uint64_t flags)
{
    if (pml4_phys == 0 || (virt & (PAGE_SIZE - 1ULL)) != 0 ||
        virt < PAGE_SIZE || virt >= 0x0000800000000000ULL) {
        return false;
    }

    size_t pml4_idx = (virt >> 39) & 0x1FFU;
    size_t pdpt_idx = (virt >> 30) & 0x1FFU;
    size_t pd_idx   = (virt >> 21) & 0x1FFU;
    size_t pt_idx   = (virt >> 12) & 0x1FFU;

    bool is_user = (flags & VMM_USER) != 0;

    uint64_t *pml4 = phys_to_table(pml4_phys);
    uint64_t *pdpt = get_or_create_next_table(pml4, pml4_idx, is_user);
    if (pdpt == NULL) {
        return false;
    }

    uint64_t *pd = get_or_create_next_table(pdpt, pdpt_idx, is_user);
    if (pd == NULL) {
        return false;
    }

    uint64_t *pt = get_or_create_next_table(pd, pd_idx, is_user);
    if (pt == NULL) {
        return false;
    }

    if ((pt[pt_idx] & VMM_PRESENT) != 0) {
        return false;
    }

    uint64_t stored_flags = (flags & (VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE)) | VMM_DEMAND;
    pt[pt_idx] = stored_flags;
    invlpg(virt);
    return true;
}

bool vmm_mark_guard_page(uintptr_t pml4_phys, uintptr_t virt)
{
    if (pml4_phys == 0 || (virt & (PAGE_SIZE - 1ULL)) != 0 ||
        virt < PAGE_SIZE || virt >= 0x0000800000000000ULL) {
        return false;
    }

    size_t pml4_idx = (virt >> 39) & 0x1FFU;
    size_t pdpt_idx = (virt >> 30) & 0x1FFU;
    size_t pd_idx   = (virt >> 21) & 0x1FFU;
    size_t pt_idx   = (virt >> 12) & 0x1FFU;

    uint64_t *pml4 = phys_to_table(pml4_phys);
    uint64_t *pdpt = get_or_create_next_table(pml4, pml4_idx, true);
    if (pdpt == NULL) {
        return false;
    }

    uint64_t *pd = get_or_create_next_table(pdpt, pdpt_idx, true);
    if (pd == NULL) {
        return false;
    }

    uint64_t *pt = get_or_create_next_table(pd, pd_idx, true);
    if (pt == NULL) {
        return false;
    }

    if ((pt[pt_idx] & VMM_PRESENT) != 0) {
        return false;
    }

    pt[pt_idx] = VMM_GUARD;
    invlpg(virt);
    return true;
}

vmm_pf_result_t vmm_handle_page_fault(uintptr_t pml4_phys, uintptr_t fault_addr, uint64_t error_code)
{
    if (pml4_phys == 0 || g_hhdm_offset == 0) {
        return VMM_PF_UNHANDLED;
    }

    /* Only non-present faults in canonical user lower half can be guard/demand entries */
    if ((error_code & (1ULL << 0)) != 0 ||
        fault_addr < PAGE_SIZE || fault_addr >= 0x0000800000000000ULL) {
        return VMM_PF_UNHANDLED;
    }

    uintptr_t page_virt = (uintptr_t)align_down((uint64_t)fault_addr, PAGE_SIZE);
    size_t pml4_idx = (page_virt >> 39) & 0x1FFU;
    size_t pdpt_idx = (page_virt >> 30) & 0x1FFU;
    size_t pd_idx   = (page_virt >> 21) & 0x1FFU;
    size_t pt_idx   = (page_virt >> 12) & 0x1FFU;

    uint64_t *pml4 = phys_to_table(pml4_phys);
    if ((pml4[pml4_idx] & VMM_PRESENT) == 0) {
        return VMM_PF_UNHANDLED;
    }

    uint64_t *pdpt = phys_to_table((uintptr_t)(pml4[pml4_idx] & VMM_ADDR_MASK));
    if ((pdpt[pdpt_idx] & VMM_PRESENT) == 0 || (pdpt[pdpt_idx] & VMM_HUGE_PAGE) != 0) {
        return VMM_PF_UNHANDLED;
    }

    uint64_t *pd = phys_to_table((uintptr_t)(pdpt[pdpt_idx] & VMM_ADDR_MASK));
    if ((pd[pd_idx] & VMM_PRESENT) == 0 || (pd[pd_idx] & VMM_HUGE_PAGE) != 0) {
        return VMM_PF_UNHANDLED;
    }

    uint64_t *pt = phys_to_table((uintptr_t)(pd[pd_idx] & VMM_ADDR_MASK));
    uint64_t pte = pt[pt_idx];
    if ((pte & VMM_PRESENT) != 0) {
        return VMM_PF_UNHANDLED;
    }

    if ((pte & VMM_GUARD) != 0) {
        return VMM_PF_GUARD_VIOLATION;
    }

    if ((pte & VMM_DEMAND) == 0) {
        return VMM_PF_UNHANDLED;
    }

    bool is_write = (error_code & (1ULL << 1)) != 0;
    bool is_user  = (error_code & (1ULL << 2)) != 0;
    bool is_exec  = (error_code & (1ULL << 4)) != 0;

    if (is_user && (pte & VMM_USER) == 0) {
        return VMM_PF_UNHANDLED;
    }
    if (is_write && (pte & VMM_WRITABLE) == 0) {
        return VMM_PF_UNHANDLED;
    }
    if (is_exec && (pte & VMM_NO_EXECUTE) != 0) {
        return VMM_PF_UNHANDLED;
    }

    uintptr_t frame = pmm_alloc_frame();
    if (frame == 0) {
        return VMM_PF_UNHANDLED;
    }
    zero_page_phys(frame);

    uint64_t final_flags = (pte & (VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE)) |
                           VMM_PRESENT | VMM_OWNED;
    pt[pt_idx] = (frame & VMM_ADDR_MASK) | final_flags;
    invlpg(page_virt);
    g_demand_fault_count++;
    return VMM_PF_HANDLED;
}

uint64_t vmm_demand_fault_count(void)
{
    return g_demand_fault_count;
}

static bool page_has_user_perms(uintptr_t pml4_phys, uintptr_t page_virt, bool require_write)
{
    if (pml4_phys == 0 || g_hhdm_offset == 0) {
        return false;
    }

    uint64_t req_flags = VMM_PRESENT | VMM_USER | (require_write ? VMM_WRITABLE : 0ULL);
    size_t pml4_idx = (page_virt >> 39) & 0x1FFULL;
    size_t pdpt_idx = (page_virt >> 30) & 0x1FFULL;
    size_t pd_idx   = (page_virt >> 21) & 0x1FFULL;
    size_t pt_idx   = (page_virt >> 12) & 0x1FFULL;

    uint64_t *pml4 = phys_to_table(pml4_phys);
    uint64_t pml4e = pml4[pml4_idx];
    if ((pml4e & (VMM_PRESENT | VMM_USER)) != (VMM_PRESENT | VMM_USER)) {
        return false;
    }

    uint64_t *pdpt = phys_to_table((uintptr_t)(pml4e & VMM_ADDR_MASK));
    uint64_t pdpte = pdpt[pdpt_idx];
    if ((pdpte & (VMM_PRESENT | VMM_USER)) != (VMM_PRESENT | VMM_USER)) {
        return false;
    }
    if ((pdpte & VMM_HUGE_PAGE) != 0) {
        return (pdpte & req_flags) == req_flags;
    }

    uint64_t *pd = phys_to_table((uintptr_t)(pdpte & VMM_ADDR_MASK));
    uint64_t pde = pd[pd_idx];
    if ((pde & (VMM_PRESENT | VMM_USER)) != (VMM_PRESENT | VMM_USER)) {
        return false;
    }
    if ((pde & VMM_HUGE_PAGE) != 0) {
        return (pde & req_flags) == req_flags;
    }

    uint64_t *pt = phys_to_table((uintptr_t)(pde & VMM_ADDR_MASK));
    uint64_t pte = pt[pt_idx];
    if ((pte & req_flags) == req_flags) {
        return true;
    }
    if ((pte & VMM_PRESENT) == 0 && (pte & VMM_DEMAND) != 0) {
        uint64_t demand_req = VMM_USER | (require_write ? VMM_WRITABLE : 0ULL);
        if ((pte & demand_req) == demand_req) {
            uint64_t synth_err = (1ULL << 2) | (require_write ? (1ULL << 1) : 0ULL);
            return vmm_handle_page_fault(pml4_phys, page_virt, synth_err) == VMM_PF_HANDLED;
        }
    }
    return false;
}

bool vmm_range_accessible(uintptr_t pml4_phys, uintptr_t virt, size_t len, bool require_write)
{
    if (len == 0 || virt < PAGE_SIZE || virt >= 0x0000800000000000ULL) {
        return false;
    }
    uint64_t max_len = 0x0000800000000000ULL - (uint64_t)virt;
    if ((uint64_t)len > max_len) {
        return false;
    }

    uintptr_t start_page = (uintptr_t)align_down((uint64_t)virt, PAGE_SIZE);
    uintptr_t end_addr = virt + (uintptr_t)len - 1ULL;
    uintptr_t end_page = (uintptr_t)align_down((uint64_t)end_addr, PAGE_SIZE);

    for (uintptr_t page = start_page; page <= end_page; page += PAGE_SIZE) {
        if (!page_has_user_perms(pml4_phys, page, require_write)) {
            return false;
        }
        if (page == end_page) {
            break;
        }
    }
    return true;
}
