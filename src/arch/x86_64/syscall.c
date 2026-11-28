#include <kernel/arch/x86_64/gdt.h>
#include <kernel/arch/x86_64/lapic.h>
#include <kernel/arch/x86_64/syscall.h>
#include <kernel/drivers/serial.h>
#include <kernel/fs/vfs.h>
#include <kernel/mm/heap.h>
#include <kernel/mm/pmm.h>
#include <kernel/mm/vmm.h>
#include <kernel/sched/sched.h>
#include <stddef.h>

#define IA32_EFER_MSR   0xC0000080U
#define IA32_STAR_MSR   0xC0000081U
#define IA32_LSTAR_MSR  0xC0000082U
#define IA32_FMASK_MSR  0xC0000084U
#define EFER_SCE_BIT    (1ULL << 0)

#define USER_ADDR_MAX    0x0000800000000000ULL
#define USER_CODE_VADDR  0x0000000000400000ULL
#define USER_STACK_VADDR 0x0000000000800000ULL

extern void x86_syscall_entry(void);
extern void usermode_enter_trampoline(uint64_t user_rip, uint64_t user_rsp);

uint64_t syscall_kernel_rsp = 0;
uint64_t syscall_user_rsp = 0;

static uint64_t saved_kernel_return_rsp = 0;
static volatile uint64_t last_user_exit_code = 0;
static volatile bool user_exited = false;
static volatile bool in_usermode = false;

#define MAX_USER_FDS 16
#define FD_MIN_DYNAMIC 3

typedef struct {
    bool in_use;
    vfs_node_t *node;
    size_t offset;
} user_fd_entry_t;

static user_fd_entry_t proc_fd_table[MAX_USER_FDS];

static inline uintptr_t read_active_cr3(void)
{
    uintptr_t cr3 = 0;
    __asm__ volatile ("mov %%cr3, %0" : "=r"(cr3));
    return cr3;
}

static bool user_range_valid(uintptr_t addr, size_t len, bool require_write)
{
    if (addr == 0 || addr < 0x1000ULL || len == 0) {
        return false;
    }
    if (addr >= USER_ADDR_MAX || (uint64_t)len > (USER_ADDR_MAX - (uint64_t)addr)) {
        return false;
    }

    uintptr_t cr3 = read_active_cr3() & VMM_ADDR_MASK;
    return vmm_range_accessible(cr3, addr, len, require_write);
}

static void fd_table_reset(void)
{
    for (int i = 0; i < MAX_USER_FDS; ++i) {
        proc_fd_table[i].in_use = false;
        proc_fd_table[i].node = NULL;
        proc_fd_table[i].offset = 0;
    }
}

static bool copy_user_cstr(uintptr_t uaddr, char *out, size_t max_len)
{
    if (out == NULL || max_len < 2 || !user_range_valid(uaddr, 1, false)) {
        return false;
    }
    uintptr_t cr3 = read_active_cr3() & VMM_ADDR_MASK;
    for (size_t i = 0; i < max_len; ++i) {
        uintptr_t cur = uaddr + i;
        if (cur >= USER_ADDR_MAX || !vmm_range_accessible(cr3, cur, 1, false)) {
            return false;
        }
        char c = *(const char *)cur;
        out[i] = c;
        if (c == '\0') {
            return i > 0;
        }
    }
    return false;
}

static bool copy_to_user_buf(uintptr_t uaddr, const uint8_t *src, size_t len)
{
    if (len == 0) {
        return true;
    }
    if (!user_range_valid(uaddr, len, true)) {
        return false;
    }
    uint8_t *dst = (uint8_t *)uaddr;
    for (size_t i = 0; i < len; ++i) {
        dst[i] = src[i];
    }
    return true;
}

static bool copy_from_user_buf(uint8_t *dst, uintptr_t uaddr, size_t len)
{
    if (len == 0) {
        return true;
    }
    if (!user_range_valid(uaddr, len, false)) {
        return false;
    }
    const uint8_t *src = (const uint8_t *)uaddr;
    for (size_t i = 0; i < len; ++i) {
        dst[i] = src[i];
    }
    return true;
}

__attribute__((noreturn))
static void unwind_to_kernel_caller(uint64_t exit_code)
{
    last_user_exit_code = exit_code;
    user_exited = true;
    in_usermode = false;

    __asm__ volatile (
        "cli\n\t"
        "mov $0x10, %%ax\n\t"
        "mov %%ax, %%ds\n\t"
        "mov %%ax, %%es\n\t"
        "mov %%ax, %%fs\n\t"
        "mov %%ax, %%gs\n\t"
        "mov %0, %%rsp\n\t"
        "pop %%r15\n\t"
        "pop %%r14\n\t"
        "pop %%r13\n\t"
        "pop %%r12\n\t"
        "pop %%rbx\n\t"
        "pop %%rbp\n\t"
        "sti\n\t"
        "ret\n\t"
        :
        : "r"(saved_kernel_return_rsp)
        : "ax", "memory"
    );
    __builtin_unreachable();
}

__attribute__((noreturn))
void usermode_abort_from_fault(uint64_t vector)
{
    if (in_usermode && saved_kernel_return_rsp != 0) {
        unwind_to_kernel_caller(128ULL + vector);
    }
    for (;;) {
        __asm__ volatile ("cli; hlt");
    }
}

static inline uint64_t rdmsr(uint32_t msr)
{
    uint32_t low = 0;
    uint32_t high = 0;
    __asm__ volatile ("rdmsr" : "=a"(low), "=d"(high) : "c"(msr));
    return ((uint64_t)high << 32) | low;
}

static inline void wrmsr(uint32_t msr, uint64_t val)
{
    __asm__ volatile ("wrmsr" : : "c"(msr), "a"((uint32_t)val), "d"((uint32_t)(val >> 32)));
}

void syscall_init(void)
{
    uint64_t efer = rdmsr(IA32_EFER_MSR);
    wrmsr(IA32_EFER_MSR, efer | EFER_SCE_BIT);

    uint64_t star = (0x0013ULL << 48) | (0x0008ULL << 32);
    wrmsr(IA32_STAR_MSR, star);
    wrmsr(IA32_LSTAR_MSR, (uint64_t)(uintptr_t)x86_syscall_entry);
    wrmsr(IA32_FMASK_MSR, (1ULL << 9) | (1ULL << 10));
}

uint64_t syscall_dispatch(uint64_t num, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4)
{
    (void)arg4;

    switch (num) {
        case SYS_WRITE: {
            const char *buf = (const char *)(uintptr_t)arg2;
            size_t len = (size_t)arg3;
            if (arg1 == 1ULL || arg1 == 2ULL) {
                if (!user_range_valid((uintptr_t)buf, len, false)) {
                    return (uint64_t)-1;
                }
                for (size_t i = 0; i < len; ++i) {
                    if (buf[i] == '\n') {
                        serial_putc('\r');
                    }
                    serial_putc(buf[i]);
                }
                return len;
            }
            if (arg1 < (uint64_t)FD_MIN_DYNAMIC || arg1 >= (uint64_t)MAX_USER_FDS ||
                !proc_fd_table[arg1].in_use) {
                return (uint64_t)-1;
            }
            if (len == 0) {
                return 0;
            }
            if (!user_range_valid((uintptr_t)buf, len, false)) {
                return (uint64_t)-1;
            }
            size_t fd = (size_t)arg1;
            size_t total_written = 0;
            uint8_t ktmp[512];
            while (total_written < len) {
                size_t chunk = len - total_written;
                if (chunk > sizeof(ktmp)) {
                    chunk = sizeof(ktmp);
                }
                if (!copy_from_user_buf(ktmp, (uintptr_t)buf + total_written, chunk)) {
                    return (uint64_t)-1;
                }
                size_t put = vfs_write(proc_fd_table[fd].node, proc_fd_table[fd].offset, ktmp, chunk);
                proc_fd_table[fd].offset += put;
                total_written += put;
                if (put < chunk) {
                    break;
                }
            }
            return (uint64_t)total_written;
        }

        case SYS_GETTID:
            return sched_current_tid();

        case SYS_YIELD:
            sched_yield();
            return 0;

        case SYS_EXIT:
            fd_table_reset();
            unwind_to_kernel_caller(arg1);

        case SYS_OPEN: {
            char path_buf[VFS_NAME_MAX * 2];
            if (!copy_user_cstr((uintptr_t)arg1, path_buf, sizeof(path_buf))) {
                return (uint64_t)-1;
            }
            uint64_t flags = arg2;
            vfs_node_t *node = vfs_lookup(path_buf);
            if (node == NULL && (flags & O_CREAT) != 0) {
                node = vfs_create(path_buf);
            }
            if (node == NULL || node->type != VFS_FILE) {
                return (uint64_t)-1;
            }
            for (int fd = FD_MIN_DYNAMIC; fd < MAX_USER_FDS; ++fd) {
                if (!proc_fd_table[fd].in_use) {
                    proc_fd_table[fd].in_use = true;
                    proc_fd_table[fd].node = node;
                    proc_fd_table[fd].offset = 0;
                    return (uint64_t)fd;
                }
            }
            return (uint64_t)-1;
        }

        case SYS_READ: {
            if (arg1 < (uint64_t)FD_MIN_DYNAMIC || arg1 >= (uint64_t)MAX_USER_FDS ||
                !proc_fd_table[arg1].in_use) {
                return (uint64_t)-1;
            }
            size_t fd = (size_t)arg1;
            uint64_t ubuf = arg2;
            size_t len = (size_t)arg3;
            if (len == 0) {
                return 0;
            }
            if (!user_range_valid((uintptr_t)ubuf, len, true)) {
                return (uint64_t)-1;
            }
            size_t total_read = 0;
            uint8_t ktmp[512];
            while (total_read < len) {
                size_t chunk = len - total_read;
                if (chunk > sizeof(ktmp)) {
                    chunk = sizeof(ktmp);
                }
                size_t got = vfs_read(proc_fd_table[fd].node, proc_fd_table[fd].offset, ktmp, chunk);
                if (got == 0) {
                    break;
                }
                if (!copy_to_user_buf((uintptr_t)(ubuf + total_read), ktmp, got)) {
                    return (uint64_t)-1;
                }
                proc_fd_table[fd].offset += got;
                total_read += got;
                if (got < chunk) {
                    break;
                }
            }
            return (uint64_t)total_read;
        }

        case SYS_CLOSE: {
            if (arg1 < (uint64_t)FD_MIN_DYNAMIC || arg1 >= (uint64_t)MAX_USER_FDS ||
                !proc_fd_table[arg1].in_use) {
                return (uint64_t)-1;
            }
            size_t fd = (size_t)arg1;
            proc_fd_table[fd].in_use = false;
            proc_fd_table[fd].node = NULL;
            proc_fd_table[fd].offset = 0;
            return 0;
        }

        case SYS_SEEK: {
            if (arg1 < (uint64_t)FD_MIN_DYNAMIC || arg1 >= (uint64_t)MAX_USER_FDS ||
                !proc_fd_table[arg1].in_use) {
                return (uint64_t)-1;
            }
            size_t fd = (size_t)arg1;
            size_t off = (size_t)arg2;
            proc_fd_table[fd].offset = off;
            return (uint64_t)off;
        }

        case SYS_SYSINFO: {
            k_sysinfo_t *info = (k_sysinfo_t *)(uintptr_t)arg1;
            if (!user_range_valid((uintptr_t)info, sizeof(k_sysinfo_t), true)) {
                return (uint64_t)-1;
            }
            info->ticks = lapic_timer_ticks();
            info->free_frames = pmm_free_frame_count();
            info->total_frames = pmm_total_frame_count();
            info->ctx_switches = sched_context_switches();
            return 0;
        }

        default:
            return (uint64_t)-1;
    }
}

static void launch_and_capture_ring3(uint64_t user_rip, uint64_t user_rsp)
{
    __asm__ volatile (
        "lea 1f(%%rip), %%rax\n\t"
        "push %%rax\n\t"
        "push %%rbp\n\t"
        "push %%rbx\n\t"
        "push %%r12\n\t"
        "push %%r13\n\t"
        "push %%r14\n\t"
        "push %%r15\n\t"
        "mov %%rsp, %0\n\t"
        "mov %1, %%rdi\n\t"
        "mov %2, %%rsi\n\t"
        "jmp usermode_enter_trampoline\n\t"
        "1:\n\t"
        : "=m"(saved_kernel_return_rsp)
        : "r"(user_rip), "r"(user_rsp)
        : "rax", "rdi", "rsi", "memory"
    );
}

bool usermode_exec_entry(uint64_t user_rip, uint64_t user_rsp, uint64_t *exit_code_out)
{
    void *kstack = kmalloc(8192);
    if (kstack == NULL) {
        return false;
    }

    uint64_t kstack_top = ((uint64_t)(uintptr_t)kstack + 8192ULL) & ~0xFULL;
    syscall_kernel_rsp = kstack_top;
    tss_set_rsp0(kstack_top);

    fd_table_reset();
    user_exited = false;
    last_user_exit_code = 0;
    in_usermode = true;

    launch_and_capture_ring3(user_rip, user_rsp);
    in_usermode = false;
    fd_table_reset();

    kfree(kstack);
    if (exit_code_out != NULL) {
        *exit_code_out = last_user_exit_code;
    }
    return user_exited;
}

__attribute__((naked))
static void ring3_payload_template(void)
{
    __asm__ volatile (
        "mov $2, %rax\n\t"
        "syscall\n\t"
        "mov $1, %rax\n\t"
        "mov $1, %rdi\n\t"
        "lea 1f(%rip), %rsi\n\t"
        "mov $47, %rdx\n\t"
        "syscall\n\t"
        "mov $3, %rax\n\t"
        "syscall\n\t"
        "mov $4, %rax\n\t"
        "mov $42, %rdi\n\t"
        "syscall\n\t"
        "1:\n\t"
        ".ascii \"[Ring3] Hello from CPL=3 via fast syscall!\\n\"\n\t"
    );
}

static void ring3_payload_end(void) {}

bool usermode_run_demo(void)
{
    uintptr_t pml4 = vmm_kernel_pml4();
    uintptr_t code_phys = pmm_alloc_frame();
    uintptr_t stack_phys = pmm_alloc_frame();

    if (code_phys == 0 || stack_phys == 0) {
        return false;
    }

    if (!vmm_map_page(pml4, USER_CODE_VADDR, code_phys, VMM_PRESENT | VMM_WRITABLE | VMM_USER) ||
        !vmm_map_page(pml4, USER_STACK_VADDR, stack_phys,
                      VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE)) {
        return false;
    }

    uint8_t *code_dst = (uint8_t *)(uintptr_t)USER_CODE_VADDR;
    const uint8_t *code_src = (const uint8_t *)(uintptr_t)ring3_payload_template;
    size_t payload_len = (size_t)((uintptr_t)ring3_payload_end - (uintptr_t)ring3_payload_template);
    if (payload_len > 512) {
        payload_len = 512;
    }
    for (size_t i = 0; i < 4096; ++i) {
        code_dst[i] = 0x90;
    }
    for (size_t i = 0; i < payload_len; ++i) {
        code_dst[i] = code_src[i];
    }

    vmm_unmap_page(pml4, USER_CODE_VADDR);
    if (!vmm_map_page(pml4, USER_CODE_VADDR, code_phys, VMM_PRESENT | VMM_USER)) {
        return false;
    }

    uint64_t exit_code = 0;
    bool ok = usermode_exec_entry(USER_CODE_VADDR, USER_STACK_VADDR + 4096ULL - 16ULL, &exit_code);

    vmm_unmap_page(pml4, USER_CODE_VADDR);
    vmm_unmap_page(pml4, USER_STACK_VADDR);
    pmm_free_frame(code_phys);
    pmm_free_frame(stack_phys);

    return ok && (exit_code == 42ULL);
}
