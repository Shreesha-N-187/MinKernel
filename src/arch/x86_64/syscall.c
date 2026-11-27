#include <kernel/arch/x86_64/gdt.h>
#include <kernel/arch/x86_64/lapic.h>
#include <kernel/arch/x86_64/syscall.h>
#include <kernel/drivers/serial.h>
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

static inline uintptr_t read_active_cr3(void)
{
    uintptr_t cr3 = 0;
    __asm__ volatile ("mov %%cr3, %0" : "=r"(cr3));
    return cr3;
}

static bool user_range_valid(uintptr_t addr, size_t len)
{
    if (addr == 0 || addr < 0x1000ULL || len == 0 || len > 4096ULL) {
        return false;
    }
    if (addr > USER_ADDR_MAX || len > (USER_ADDR_MAX - addr)) {
        return false;
    }

    uintptr_t cr3 = read_active_cr3();
    uintptr_t start_page = addr & ~(PAGE_SIZE - 1ULL);
    uintptr_t end_addr = addr + len - 1ULL;
    uintptr_t end_page = end_addr & ~(PAGE_SIZE - 1ULL);

    for (uintptr_t page = start_page; page <= end_page; page += PAGE_SIZE) {
        if (vmm_virt_to_phys(cr3, page) == 0) {
            return false;
        }
        if (page == end_page) {
            break;
        }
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
            int fd = (int)arg1;
            const char *buf = (const char *)(uintptr_t)arg2;
            size_t len = (size_t)arg3;
            if ((fd != 1 && fd != 2) || !user_range_valid((uintptr_t)buf, len)) {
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

        case SYS_GETTID:
            return sched_current_tid();

        case SYS_YIELD:
            sched_yield();
            return 0;

        case SYS_EXIT:
            unwind_to_kernel_caller(arg1);

        case SYS_SYSINFO: {
            k_sysinfo_t *info = (k_sysinfo_t *)(uintptr_t)arg1;
            if (!user_range_valid((uintptr_t)info, sizeof(k_sysinfo_t))) {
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

    user_exited = false;
    last_user_exit_code = 0;
    in_usermode = true;

    launch_and_capture_ring3(user_rip, user_rsp);
    in_usermode = false;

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
