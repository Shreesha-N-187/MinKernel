#include <kernel/arch/x86_64/gdt.h>
#include <kernel/arch/x86_64/syscall.h>
#include <kernel/exec/elf.h>
#include <kernel/fs/vfs.h>
#include <kernel/mm/heap.h>
#include <kernel/mm/pmm.h>
#include <kernel/mm/vmm.h>
#include <kernel/proc/proc.h>

#define EI_NIDENT           16
#define ELFMAG0             0x7F
#define ELFMAG1             'E'
#define ELFMAG2             'L'
#define ELFMAG3             'F'
#define ELFCLASS64          2
#define ELFDATA2LSB         1
#define ET_EXEC             2
#define EM_X86_64           62
#define PT_LOAD             1

#define PF_X                0x1U
#define PF_W                0x2U
#define PF_R                0x4U

#define USER_STACK_BASE     0x00000000007FC000ULL
#define USER_STACK_PAGES    4ULL
#define USER_STACK_GUARD    (USER_STACK_BASE - 0x1000ULL)
#define MAX_MAPPED_USER_PAGES 64

typedef struct {
    uint8_t e_ident[EI_NIDENT];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
} __attribute__((packed)) elf64_ehdr_t;

typedef struct {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
} __attribute__((packed)) elf64_phdr_t;

typedef struct {
    uint64_t vaddr;
    uintptr_t paddr;
} mapped_user_page_t;

static void cleanup_user_space(uintptr_t user_pml4, mapped_user_page_t *pages, size_t count)
{
    vmm_switch_pml4(vmm_kernel_pml4());
    for (size_t i = 0; i < count; ++i) {
        vmm_unmap_page(user_pml4, pages[i].vaddr);
        pmm_free_frame(pages[i].paddr);
    }
    vmm_destroy_user_pml4(user_pml4);
}

static bool prepare_user_address_space(
    const uint8_t *image,
    size_t image_size,
    uintptr_t *pml4_out,
    mapped_user_page_t *mapped_out,
    size_t *mapped_count_out,
    uint64_t *entry_rip_out,
    uint64_t *entry_rsp_out
) {
    if (image == NULL || image_size < sizeof(elf64_ehdr_t) ||
        pml4_out == NULL || mapped_out == NULL || mapped_count_out == NULL ||
        entry_rip_out == NULL || entry_rsp_out == NULL) {
        return false;
    }

    const elf64_ehdr_t *ehdr = (const elf64_ehdr_t *)image;
    if (ehdr->e_ident[0] != ELFMAG0 ||
        ehdr->e_ident[1] != ELFMAG1 ||
        ehdr->e_ident[2] != ELFMAG2 ||
        ehdr->e_ident[3] != ELFMAG3 ||
        ehdr->e_ident[4] != ELFCLASS64 ||
        ehdr->e_ident[5] != ELFDATA2LSB ||
        ehdr->e_type != ET_EXEC ||
        ehdr->e_machine != EM_X86_64 ||
        ehdr->e_version != 1 ||
        ehdr->e_ehsize != sizeof(elf64_ehdr_t) ||
        ehdr->e_phnum == 0) {
        return false;
    }

    const uint64_t user_va_limit = 0x0000800000000000ULL;
    if (ehdr->e_entry < 0x1000ULL || ehdr->e_entry >= user_va_limit) {
        return false;
    }

    if (ehdr->e_phentsize != sizeof(elf64_phdr_t)) {
        return false;
    }
    if ((uint64_t)ehdr->e_phnum > UINT64_MAX / sizeof(elf64_phdr_t)) {
        return false;
    }
    uint64_t ph_bytes = (uint64_t)ehdr->e_phnum * sizeof(elf64_phdr_t);
    if (ehdr->e_phoff > (uint64_t)image_size || ph_bytes > (uint64_t)image_size - ehdr->e_phoff) {
        return false;
    }

    uintptr_t user_pml4 = vmm_create_user_pml4();
    if (user_pml4 == 0) {
        return false;
    }

    size_t mapped_count = 0;
    bool has_load = false;
    bool entry_valid = false;
    const elf64_phdr_t *phdrs = (const elf64_phdr_t *)(image + ehdr->e_phoff);

    for (uint16_t i = 0; i < ehdr->e_phnum; ++i) {
        const elf64_phdr_t *ph = &phdrs[i];
        if (ph->p_type != PT_LOAD || ph->p_memsz == 0) {
            continue;
        }

        if (ph->p_filesz > ph->p_memsz ||
            ph->p_offset > (uint64_t)image_size ||
            ph->p_filesz > (uint64_t)image_size - ph->p_offset ||
            ph->p_vaddr < 0x1000ULL ||
            ph->p_vaddr >= user_va_limit ||
            ph->p_memsz > user_va_limit - ph->p_vaddr) {
            cleanup_user_space(user_pml4, mapped_out, mapped_count);
            return false;
        }

        uint64_t seg_start = ph->p_vaddr & ~0xFFFULL;
        uint64_t seg_end_raw = ph->p_vaddr + ph->p_memsz;
        uint64_t seg_end = (seg_end_raw + 0xFFFULL) & ~0xFFFULL;

        uint64_t stack_limit = USER_STACK_BASE + (USER_STACK_PAGES * 0x1000ULL);
        if (seg_start < stack_limit && seg_end > USER_STACK_GUARD) {
            cleanup_user_space(user_pml4, mapped_out, mapped_count);
            return false;
        }

        uint64_t final_flags = VMM_PRESENT | VMM_USER;
        if ((ph->p_flags & PF_W) != 0) {
            final_flags |= VMM_WRITABLE | VMM_NO_EXECUTE;
        } else if ((ph->p_flags & PF_X) == 0) {
            final_flags |= VMM_NO_EXECUTE;
        }

        for (uint64_t page = seg_start; page < seg_end; page += 0x1000ULL) {
            bool already_mapped = false;
            for (size_t m = 0; m < mapped_count; ++m) {
                if (mapped_out[m].vaddr == page) {
                    already_mapped = true;
                    break;
                }
            }
            if (already_mapped || mapped_count >= MAX_MAPPED_USER_PAGES) {
                cleanup_user_space(user_pml4, mapped_out, mapped_count);
                return false;
            }

            uintptr_t frame = pmm_alloc_frame();
            if (frame == 0 ||
                !vmm_map_page(user_pml4, page, frame, VMM_PRESENT | VMM_WRITABLE | VMM_USER)) {
                if (frame != 0) {
                    pmm_free_frame(frame);
                }
                cleanup_user_space(user_pml4, mapped_out, mapped_count);
                return false;
            }

            mapped_out[mapped_count].vaddr = page;
            mapped_out[mapped_count].paddr = frame;
            mapped_count++;
        }

        vmm_switch_pml4(user_pml4);

        for (uint64_t page = seg_start; page < seg_end; page += 0x1000ULL) {
            uint8_t *dst = (uint8_t *)(uintptr_t)page;
            for (size_t b = 0; b < 4096; ++b) {
                dst[b] = 0;
            }
        }

        uint8_t *vdest = (uint8_t *)(uintptr_t)ph->p_vaddr;
        const uint8_t *fsrc = image + ph->p_offset;
        for (uint64_t b = 0; b < ph->p_filesz; ++b) {
            vdest[b] = fsrc[b];
        }

        vmm_switch_pml4(vmm_kernel_pml4());

        for (uint64_t page = seg_start; page < seg_end; page += 0x1000ULL) {
            for (size_t m = 0; m < mapped_count; ++m) {
                if (mapped_out[m].vaddr == page) {
                    vmm_unmap_page(user_pml4, page);
                    if (!vmm_map_page(user_pml4, page, mapped_out[m].paddr, final_flags)) {
                        cleanup_user_space(user_pml4, mapped_out, mapped_count);
                        return false;
                    }
                    break;
                }
            }
        }

        has_load = true;
        if ((ph->p_flags & PF_X) != 0 &&
            (ph->p_flags & PF_W) == 0 &&
            ehdr->e_entry >= ph->p_vaddr &&
            ehdr->e_entry < seg_end_raw) {
            entry_valid = true;
        }
    }

    if (!has_load || !entry_valid) {
        cleanup_user_space(user_pml4, mapped_out, mapped_count);
        return false;
    }

    if (!vmm_mark_guard_page(user_pml4, USER_STACK_GUARD)) {
        cleanup_user_space(user_pml4, mapped_out, mapped_count);
        return false;
    }

    for (uint64_t p = 0; p + 1ULL < USER_STACK_PAGES; ++p) {
        uint64_t vaddr = USER_STACK_BASE + (p * 0x1000ULL);
        if (!vmm_mark_demand_page(user_pml4, vaddr, VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE)) {
            cleanup_user_space(user_pml4, mapped_out, mapped_count);
            return false;
        }
    }

    if (mapped_count >= MAX_MAPPED_USER_PAGES) {
        cleanup_user_space(user_pml4, mapped_out, mapped_count);
        return false;
    }

    uint64_t top_stack_va = USER_STACK_BASE + ((USER_STACK_PAGES - 1ULL) * 0x1000ULL);
    uintptr_t top_stack_frame = pmm_alloc_frame();
    if (top_stack_frame == 0 ||
        !vmm_map_page(user_pml4, top_stack_va, top_stack_frame,
                      VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE)) {
        if (top_stack_frame != 0) {
            pmm_free_frame(top_stack_frame);
        }
        cleanup_user_space(user_pml4, mapped_out, mapped_count);
        return false;
    }

    mapped_out[mapped_count].vaddr = top_stack_va;
    mapped_out[mapped_count].paddr = top_stack_frame;
    mapped_count++;

    *pml4_out = user_pml4;
    *mapped_count_out = mapped_count;
    *entry_rip_out = ehdr->e_entry;
    *entry_rsp_out = USER_STACK_BASE + (USER_STACK_PAGES * 0x1000ULL) - 16ULL;
    return true;
}

bool elf64_build_process(
    const uint8_t *image,
    size_t image_size,
    uint64_t ppid,
    process_t **proc_out,
    uint64_t *entry_rip_out,
    uint64_t *entry_rsp_out
) {
    if (proc_out == NULL || entry_rip_out == NULL || entry_rsp_out == NULL) {
        return false;
    }

    uintptr_t user_pml4 = 0;
    mapped_user_page_t mapped[MAX_MAPPED_USER_PAGES];
    size_t mapped_count = 0;
    uint64_t rip = 0;
    uint64_t rsp = 0;

    if (!prepare_user_address_space(image, image_size, &user_pml4, mapped, &mapped_count, &rip, &rsp)) {
        return false;
    }

    process_t *proc = proc_create(ppid, user_pml4);
    if (proc == NULL) {
        cleanup_user_space(user_pml4, mapped, mapped_count);
        return false;
    }

    if (mapped_count > PROC_MAX_PAGES) {
        proc_destroy(proc);
        return false;
    }

    for (size_t i = 0; i < mapped_count; ++i) {
        proc->mapped[i].vaddr = mapped[i].vaddr;
        proc->mapped[i].paddr = mapped[i].paddr;
    }
    proc->mapped_count = mapped_count;

    *proc_out = proc;
    *entry_rip_out = rip;
    *entry_rsp_out = rsp;
    return true;
}

bool elf64_exec_buffer(const uint8_t *image, size_t image_size, uint64_t *exit_code_out)
{
    uintptr_t user_pml4 = 0;
    mapped_user_page_t mapped[MAX_MAPPED_USER_PAGES];
    size_t mapped_count = 0;
    uint64_t entry_rip = 0;
    uint64_t entry_rsp = 0;

    if (!prepare_user_address_space(
            image, image_size, &user_pml4, mapped, &mapped_count, &entry_rip, &entry_rsp)) {
        return false;
    }

    uint64_t exit_code = 0;
    vmm_switch_pml4(user_pml4);
    bool ok = usermode_exec_entry(entry_rip, entry_rsp, &exit_code);
    cleanup_user_space(user_pml4, mapped, mapped_count);

    if (exit_code_out != NULL) {
        *exit_code_out = exit_code;
    }
    return ok;
}

bool elf64_exec_path(const char *path, uint64_t *exit_code_out)
{
    vfs_node_t *node = vfs_lookup(path);
    if (node == NULL || node->type != VFS_FILE || node->size == 0) {
        return false;
    }

    uint8_t *buf = (uint8_t *)kmalloc(node->size);
    if (buf == NULL) {
        return false;
    }

    size_t read_bytes = vfs_read(node, 0, buf, node->size);
    bool ok = false;
    if (read_bytes == node->size) {
        ok = elf64_exec_buffer(buf, read_bytes, exit_code_out);
    }

    kfree(buf);
    return ok;
}
