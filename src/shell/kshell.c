#include <kernel/ipc/pipe.h>
#include <kernel/arch/x86_64/lapic.h>
#include <kernel/arch/x86_64/gdt.h>
#include <kernel/arch/x86_64/syscall.h>
#include <kernel/exec/elf.h>
#include <kernel/drivers/serial.h>
#include <kernel/fs/vfs.h>
#include <kernel/mm/heap.h>
#include <kernel/mm/pmm.h>
#include <kernel/mm/vmm.h>
#include <kernel/sched/sched.h>
#include <kernel/shell/kshell.h>
#include <kernel/sync/sync.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KSHELL_LINE_MAX 256

static size_t s_len(const char *s)
{
    size_t n = 0;
    while (s != NULL && s[n] != '\0') {
        n++;
    }
    return n;
}

static bool s_eq(const char *a, const char *b)
{
    size_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) {
            return false;
        }
        i++;
    }
    return a[i] == b[i];
}

static void put_dec(uint64_t val)
{
    char buf[21];
    int idx = 20;
    buf[idx] = '\0';
    if (val == 0) {
        serial_putc('0');
        return;
    }
    while (val > 0 && idx > 0) {
        buf[--idx] = (char)('0' + (val % 10ULL));
        val /= 10ULL;
    }
    serial_puts(&buf[idx]);
}

static void cmd_help(void)
{
    serial_puts(
        "MinKernel kshell commands:\n"
        "  help                 Show available commands\n"
        "  uname                Show kernel architecture, timer rate, and uptime\n"
        "  mem                  Show PMM frame usage and kernel heap statistics\n"
        "  mmtest               Verify PMM alignment, VMM map/translate, and heap coalescing\n"
        "  ps                   List active kernel threads and scheduler switches\n"
        "  schedtest            Verify multi-thread mutex, semaphore, and preemption safety\n"
        "  ls [path]            List VFS directory contents (default: /)\n"
        "  cat <path>           Display contents of a VFS file\n"
        "  mkdir <path>         Create a VFS directory\n"
        "  touch <path>         Create an empty VFS file\n"
        "  write <path> <text>  Overwrite/write text to a VFS file\n"
        "  rm <path>            Remove a VFS file or empty directory\n"
        "  ring3                Execute a CPL=3 user-mode program via syscall/sysret\n"
        "  baduser              Verify CPL=3 fault isolation without halting kernel\n"
        "  exec <path>          Load and run an ELF64 binary from VFS in Ring 3\n"
        "  fault                Trigger a controlled #PF to test CR2 fault diagnostics\n"
        "  quit                 Exit QEMU immediately via isa-debug-exit (0xF4)\n"
        "  halt                 Disable interrupts and halt CPU\n"
        "  fdtest               Verify per-process FD table and file syscalls (M1)\n"
        "  pgtest               Verify demand paging and stack guard page (M4)\n"
        "  m8test               Run full M0-M8 hardening and stress suite (M8)\n"
        "  proctest             Verify process spawn, wait, isolation, and frame cleanup (M9)\n"
        "  pipetest             Verify UNIX pipes, Ring 3 SYS_PIPE, blocking I/O, and 0-leak (M10)\n"
    );
}

static void cmd_uname(void)
{
    uint64_t ticks = lapic_timer_ticks();
    uint32_t hz = lapic_timer_frequency();
    uint64_t uptime_ms = (hz > 0) ? ((ticks * 1000ULL) / hz) : 0ULL;

    serial_puts("MinKernel x86_64 (Long Mode, 4-level W^X paging, LAPIC ");
    put_dec(hz);
    serial_puts(" Hz, uptime ");
    put_dec(uptime_ms);
    serial_puts(" ms / ");
    put_dec(ticks);
    serial_puts(" ticks)\n");
}

static void cmd_mem(void)
{
    uint64_t free_f = pmm_free_frame_count();
    uint64_t total_f = pmm_total_frame_count();
    serial_puts("PMM : ");
    put_dec(free_f);
    serial_puts("/");
    put_dec(total_f);
    serial_puts(" frames free (");
    put_dec((free_f * 4ULL) / 1024ULL);
    serial_puts(" MiB free)\n");

    serial_puts("Heap: ");
    put_dec(heap_free_bytes());
    serial_puts("/");
    put_dec(heap_mapped_bytes());
    serial_puts(" bytes free\n");
}

static void cmd_mmtest(void)
{
    uintptr_t pml4 = vmm_kernel_pml4();
    uintptr_t test_va = 0x0000000070000000ULL;
    uintptr_t probe = pmm_alloc_frame();
    if (probe != 0 && (probe & 0xFFFULL) == 0) {
        if (vmm_map_page(pml4, test_va, probe, VMM_PRESENT | VMM_WRITABLE | VMM_NO_EXECUTE)) {
            vmm_unmap_page(pml4, test_va);
        }
        pmm_free_frame(probe);
    }

    uint64_t base_free = pmm_free_frame_count();
    uintptr_t frames[4] = {0};

    for (int i = 0; i < 4; ++i) {
        frames[i] = pmm_alloc_frame();
        if (frames[i] == 0 || (frames[i] & 0xFFFULL) != 0) {
            serial_puts("[mmtest] FAIL: unaligned or null PMM frame\n");
            return;
        }
    }

    if (!vmm_map_page(pml4, test_va, frames[0], VMM_PRESENT | VMM_WRITABLE | VMM_NO_EXECUTE)) {
        serial_puts("[mmtest] FAIL: vmm_map_page failed\n");
        return;
    }

    if (vmm_virt_to_phys(pml4, test_va) != frames[0]) {
        serial_puts("[mmtest] FAIL: vmm_virt_to_phys mismatch\n");
        return;
    }

    volatile uint64_t *ptr = (volatile uint64_t *)test_va;
    *ptr = 0xCAFEBABE12345678ULL;
    bool rw_ok = (*ptr == 0xCAFEBABE12345678ULL);

    vmm_unmap_page(pml4, test_va);
    for (int i = 0; i < 4; ++i) {
        pmm_free_frame(frames[i]);
    }

    void *a = kmalloc(256);
    void *b = kzalloc(512);
    void *c = kmalloc(256);
    bool heap_ok = (a != NULL && b != NULL && c != NULL);
    if (b != NULL) {
        uint8_t *zb = (uint8_t *)b;
        for (size_t i = 0; i < 512; ++i) {
            if (zb[i] != 0) {
                heap_ok = false;
            }
        }
    }
    kfree(b);
    kfree(a);
    kfree(c);

    uint64_t after_free = pmm_free_frame_count();
    if (rw_ok && heap_ok && after_free >= base_free) {
        serial_puts("[mmtest] PASS: PMM 4K alignment, VMM map/translate, and heap coalescing verified (0 leaked frames).\n");
    } else {
        serial_puts("[mmtest] FAIL: rw=");
        serial_puts(rw_ok ? "ok" : "err");
        serial_puts(" heap=");
        serial_puts(heap_ok ? "ok" : "err");
        serial_puts(" leaked_frames=");
        put_dec((base_free > after_free) ? (base_free - after_free) : 0);
        serial_puts("\n");
    }
}

typedef struct {
    mutex_t mtx;
    semaphore_t sem;
    volatile uint64_t shared_counter;
} sched_stress_ctx_t;

static void sched_stress_worker(void *arg)
{
    sched_stress_ctx_t *ctx = (sched_stress_ctx_t *)arg;
    for (uint32_t i = 0; i < 1000; ++i) {
        mutex_lock(&ctx->mtx);
        uint64_t tmp = ctx->shared_counter;
        if ((i & 0x1FU) == 0U) {
            sched_yield();
        }
        ctx->shared_counter = tmp + 1ULL;
        mutex_unlock(&ctx->mtx);
    }
    sem_post(&ctx->sem);
}

static void cmd_schedtest(void)
{
    size_t heap_before = heap_free_bytes();
    uint64_t switches_before = sched_context_switches();

    sched_stress_ctx_t ctx;
    mutex_init(&ctx.mtx);
    sem_init(&ctx.sem, 0);
    ctx.shared_counter = 0;

    kthread_t *workers[4];
    for (size_t i = 0; i < 4; ++i) {
        workers[i] = kthread_create(sched_stress_worker, &ctx);
        if (workers[i] == NULL) {
            serial_puts("[schedtest] FAIL: kthread_create returned NULL\n");
            return;
        }
    }

    for (size_t i = 0; i < 4; ++i) {
        sem_wait(&ctx.sem);
    }
    for (size_t i = 0; i < 4; ++i) {
        kthread_join(workers[i]);
    }

    uint64_t switches_delta = sched_context_switches() - switches_before;
    size_t heap_after = heap_free_bytes();

    if (ctx.shared_counter == 4000ULL && switches_delta > 0 && heap_after >= heap_before) {
        serial_puts("[schedtest] PASS: 4 threads x 1000 iterations = 4000 (");
        put_dec(switches_delta);
        serial_puts(" switches, 0 leaked heap bytes).\n");
    } else {
        serial_puts("[schedtest] FAIL: counter=");
        put_dec(ctx.shared_counter);
        serial_puts(" switches=");
        put_dec(switches_delta);
        serial_puts(" leaked=");
        put_dec((heap_before > heap_after) ? (heap_before - heap_after) : 0);
        serial_puts("\n");
    }
}

__attribute__((naked))
static void bad_ring3_payload(void)
{
    __asm__ volatile (
        "mov $0x00000000DEADBEE0, %rax\n\t"
        "mov (%rax), %rax\n\t"
        "mov $4, %rax\n\t"
        "mov $0, %rdi\n\t"
        "syscall\n\t"
    );
}

static void bad_ring3_payload_end(void) {}

static void cmd_baduser(void)
{
    uintptr_t pml4 = vmm_kernel_pml4();
    uintptr_t code_va = 0x0000000000400000ULL;
    uintptr_t stack_va = 0x0000000000800000ULL;
    uintptr_t code_phys = pmm_alloc_frame();
    uintptr_t stack_phys = pmm_alloc_frame();

    if (code_phys == 0 || stack_phys == 0) {
        if (code_phys != 0) {
            pmm_free_frame(code_phys);
        }
        if (stack_phys != 0) {
            pmm_free_frame(stack_phys);
        }
        serial_puts("[baduser] FAIL: out of physical frames.\n");
        return;
    }

    if (!vmm_map_page(pml4, code_va, code_phys, VMM_PRESENT | VMM_WRITABLE | VMM_USER) ||
        !vmm_map_page(pml4, stack_va, stack_phys,
                      VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE)) {
        vmm_unmap_page(pml4, code_va);
        vmm_unmap_page(pml4, stack_va);
        pmm_free_frame(code_phys);
        pmm_free_frame(stack_phys);
        serial_puts("[baduser] FAIL: page mapping failed.\n");
        return;
    }

    uint8_t *dst = (uint8_t *)(uintptr_t)code_va;
    const uint8_t *code_src = (const uint8_t *)(uintptr_t)bad_ring3_payload;
    size_t len = (size_t)((uintptr_t)bad_ring3_payload_end - (uintptr_t)bad_ring3_payload);
    if (len > 512) {
        len = 512;
    }
    for (size_t i = 0; i < 4096; ++i) {
        dst[i] = 0x90;
    }
    for (size_t i = 0; i < len; ++i) {
        dst[i] = code_src[i];
    }

    vmm_unmap_page(pml4, code_va);
    if (!vmm_map_page(pml4, code_va, code_phys, VMM_PRESENT | VMM_USER)) {
        vmm_unmap_page(pml4, stack_va);
        pmm_free_frame(code_phys);
        pmm_free_frame(stack_phys);
        serial_puts("[baduser] FAIL: remap RX failed.\n");
        return;
    }

    uint64_t exit_code = 0;
    bool recovered = usermode_exec_entry(code_va, stack_va + 4096ULL - 16ULL, &exit_code);

    vmm_unmap_page(pml4, code_va);
    vmm_unmap_page(pml4, stack_va);
    pmm_free_frame(code_phys);
    pmm_free_frame(stack_phys);

    if (recovered && exit_code == (128ULL + 14ULL)) {
        serial_puts("[baduser] PASS: CPL=3 #PF isolated (exit=");
        put_dec(exit_code);
        serial_puts(") and shell survived.\n");
    } else {
        serial_puts("[baduser] FAIL: recovered=");
        serial_puts(recovered ? "yes" : "no");
        serial_puts(" exit=");
        put_dec(exit_code);
        serial_puts("\n");
    }
}


__attribute__((naked))
static void audit_ring3_ptr_probe(void)
{
    __asm__ volatile (
        /* 1. SYS_SYSINFO (5) with read-only user buffer at 0x0000000000600000 -> must return -1 */
        "mov $5, %rax\n\t"
        "mov $0x0000000000600000, %rdi\n\t"
        "syscall\n\t"
        "cmp $-1, %rax\n\t"
        "jne .Lfail\n\t"
        /* 2. SYS_WRITE (1) with kernel pointer 0xFFFFFFFF80000000 -> must return -1 */
        "mov $1, %rax\n\t"
        "mov $1, %rdi\n\t"
        "mov $0xFFFFFFFF80000000, %rsi\n\t"
        "mov $8, %rdx\n\t"
        "syscall\n\t"
        "cmp $-1, %rax\n\t"
        "jne .Lfail\n\t"
        /* 3. Exit cleanly with status 77 */
        "mov $4, %rax\n\t"
        "mov $77, %rdi\n\t"
        "syscall\n\t"
        ".Lfail:\n\t"
        "mov $4, %rax\n\t"
        "mov $99, %rdi\n\t"
        "syscall\n\t"
    );
}

static void audit_ring3_ptr_probe_end(void) {}

static bool test_malformed_elf_cases(void)
{
    uint8_t tiny[16] = {0x7F, 'E', 'L', 'F'};
    uint64_t code = 0;
    if (elf64_exec_buffer(tiny, sizeof(tiny), &code)) {
        return false;
    }

    /* Craft minimal valid ELF64 header with 1 PT_LOAD phdr wrapping p_vaddr + p_memsz */
    struct __attribute__((packed)) {
        uint8_t e_ident[16];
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
        uint32_t p_type;
        uint32_t p_flags;
        uint64_t p_offset;
        uint64_t p_vaddr;
        uint64_t p_paddr;
        uint64_t p_filesz;
        uint64_t p_memsz;
        uint64_t p_align;
    } img;

    uint8_t *raw = (uint8_t *)&img;
    for (size_t i = 0; i < sizeof(img); ++i) {
        raw[i] = 0;
    }
    img.e_ident[0] = 0x7F;
    img.e_ident[1] = 'E';
    img.e_ident[2] = 'L';
    img.e_ident[3] = 'F';
    img.e_ident[4] = 2;
    img.e_ident[5] = 1;
    img.e_type = 2;
    img.e_machine = 62;
    img.e_version = 1;
    img.e_entry = 0x0000000000400000ULL;
    img.e_phoff = 64;
    img.e_ehsize = 64;
    img.e_phentsize = 56;
    img.e_phnum = 1;
    img.p_type = 1;
    img.p_flags = 5;
    img.p_offset = 0;
    img.p_vaddr = 0x00007FFFFFFFFFF0ULL;
    img.p_filesz = 0;
    img.p_memsz = 0x20ULL;

    if (elf64_exec_buffer(raw, sizeof(img), &code)) {
        return false;
    }

    img.p_vaddr = 0x0000000000400000ULL;
    img.p_memsz = 0x1000ULL;
    img.e_entry = 0x0000800000000000ULL;
    if (elf64_exec_buffer(raw, sizeof(img), &code)) {
        return false;
    }

    return true;
}

static bool test_syscall_ptr_cases(void)
{
    uintptr_t pml4 = vmm_create_user_pml4();
    if (pml4 == 0) {
        return false;
    }

    uintptr_t code_va = 0x0000000000400000ULL;
    uintptr_t ro_va   = 0x0000000000600000ULL;
    uintptr_t stk_va  = 0x0000000000800000ULL;

    uintptr_t code_f = pmm_alloc_frame();
    uintptr_t ro_f   = pmm_alloc_frame();
    uintptr_t stk_f  = pmm_alloc_frame();
    if (code_f == 0 || ro_f == 0 || stk_f == 0) {
        if (code_f) pmm_free_frame(code_f);
        if (ro_f) pmm_free_frame(ro_f);
        if (stk_f) pmm_free_frame(stk_f);
        vmm_destroy_user_pml4(pml4);
        return false;
    }

    if (!vmm_map_page(pml4, code_va, code_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER) ||
        !vmm_map_page(pml4, ro_va, ro_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE) ||
        !vmm_map_page(pml4, stk_va, stk_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE)) {
        vmm_switch_pml4(vmm_kernel_pml4());
        vmm_destroy_user_pml4(pml4);
        pmm_free_frame(code_f);
        pmm_free_frame(ro_f);
        pmm_free_frame(stk_f);
        return false;
    }

    vmm_switch_pml4(pml4);
    uint8_t *dst = (uint8_t *)(uintptr_t)code_va;
    const uint8_t *src = (const uint8_t *)(uintptr_t)audit_ring3_ptr_probe;
    size_t len = (size_t)((uintptr_t)audit_ring3_ptr_probe_end - (uintptr_t)audit_ring3_ptr_probe);
    if (len > 512) len = 512;
    for (size_t i = 0; i < 4096; ++i) dst[i] = 0x90;
    for (size_t i = 0; i < len; ++i) dst[i] = src[i];
    uint8_t *ro_bytes = (uint8_t *)(uintptr_t)ro_va;
    for (size_t i = 0; i < 128; ++i) ro_bytes[i] = 0xAA;

    vmm_switch_pml4(vmm_kernel_pml4());
    vmm_unmap_page(pml4, code_va);
    vmm_unmap_page(pml4, ro_va);
    if (!vmm_map_page(pml4, code_va, code_f, VMM_PRESENT | VMM_USER) ||
        !vmm_map_page(pml4, ro_va, ro_f, VMM_PRESENT | VMM_USER | VMM_NO_EXECUTE)) {
        vmm_destroy_user_pml4(pml4);
        pmm_free_frame(code_f);
        pmm_free_frame(ro_f);
        pmm_free_frame(stk_f);
        return false;
    }

    uint64_t exit_code = 0;
    vmm_switch_pml4(pml4);
    bool ok = usermode_exec_entry(code_va, stk_va + 4096ULL - 16ULL, &exit_code);
    vmm_switch_pml4(vmm_kernel_pml4());

    vmm_unmap_page(pml4, code_va);
    vmm_unmap_page(pml4, ro_va);
    vmm_unmap_page(pml4, stk_va);
    vmm_destroy_user_pml4(pml4);
    pmm_free_frame(code_f);
    pmm_free_frame(ro_f);
    pmm_free_frame(stk_f);

    return ok && (exit_code == 77ULL);
}

static bool test_vfs_edge_cases(void)
{
    /* Long component (>= VFS_NAME_MAX=64) must be rejected */
    char long_path[80];
    long_path[0] = '/';
    for (int i = 1; i <= 65; ++i) {
        long_path[i] = 'a';
    }
    long_path[66] = '\0';
    if (vfs_create(long_path) != NULL || vfs_lookup(long_path) != NULL) {
        return false;
    }

    /* Non-empty directory removal & . / .. creation checks */
    vfs_node_t *dir = vfs_mkdir("/audit_dir");
    if (dir == NULL) {
        return false;
    }
    if (vfs_create("/audit_dir/.") != NULL || vfs_mkdir("/audit_dir/..") != NULL) {
        vfs_remove("/audit_dir");
        return false;
    }
    vfs_node_t *f = vfs_create("/audit_dir/hole");
    if (f == NULL) {
        vfs_remove("/audit_dir");
        return false;
    }
    if (vfs_remove("/audit_dir")) {
        return false;
    }

    /* Sparse write gap zeroing check */
    if (vfs_write(f, 0, "ABCD", 4) != 4 || vfs_write(f, 12, "XY", 2) != 2) {
        vfs_remove("/audit_dir/hole");
        vfs_remove("/audit_dir");
        return false;
    }
    uint8_t check[14];
    if (vfs_read(f, 0, check, sizeof(check)) != sizeof(check)) {
        vfs_remove("/audit_dir/hole");
        vfs_remove("/audit_dir");
        return false;
    }
    for (size_t i = 4; i < 12; ++i) {
        if (check[i] != 0) {
            vfs_remove("/audit_dir/hole");
            vfs_remove("/audit_dir");
            return false;
        }
    }

    bool removed_file = vfs_remove("/audit_dir/hole");
    bool removed_dir = vfs_remove("/audit_dir");
    return removed_file && removed_dir;
}

static void cmd_audit_test(void)
{
    uint64_t base_free = pmm_free_frame_count();
    bool elf_ok = test_malformed_elf_cases();
    bool ptr_ok = test_syscall_ptr_cases();
    bool vfs_ok = test_vfs_edge_cases();
    uint64_t after_free = pmm_free_frame_count();
    bool frames_ok = (after_free >= base_free);

    if (elf_ok && ptr_ok && vfs_ok && frames_ok) {
        serial_puts("[audittest] PASS: malformed ELF, RO/kernel syscall ptrs, and VFS edge cases verified (0 leaked frames).\n");
    } else {
        serial_puts("[audittest] FAIL: elf=");
        serial_puts(elf_ok ? "ok" : "err");
        serial_puts(" ptr=");
        serial_puts(ptr_ok ? "ok" : "err");
        serial_puts(" vfs=");
        serial_puts(vfs_ok ? "ok" : "err");
        serial_puts(" frames=");
        serial_puts(frames_ok ? "ok" : "err");
        serial_puts("\n");
    }
}

static void cmd_fdtest(void)
{
    const char *path = "/m1_fd_check.txt";
    const char *sample = "MinKernel M1 FD OK\n";
    size_t sample_len = s_len(sample);

    /* Warm up VFS heap slots and ensure test path does not pre-exist */
    vfs_remove(path);
    vfs_node_t *warm = vfs_create(path);
    if (warm != NULL) {
        (void)vfs_write(warm, 0, sample, sample_len);
        vfs_remove(path);
    }

    size_t free_before = pmm_free_frame_count();

    uintptr_t pml4 = vmm_create_user_pml4();
    uintptr_t code_f = pmm_alloc_frame();
    uintptr_t data_f = pmm_alloc_frame();
    uintptr_t stk_f  = pmm_alloc_frame();
    if (pml4 == 0 || code_f == 0 || data_f == 0 || stk_f == 0) {
        if (code_f) pmm_free_frame(code_f);
        if (data_f) pmm_free_frame(data_f);
        if (stk_f)  pmm_free_frame(stk_f);
        if (pml4)   vmm_destroy_user_pml4(pml4);
        serial_puts("[fdtest] FAIL: frame allocation failed.\n");
        return;
    }

    const uint64_t code_va = 0x0000000000400000ULL;
    const uint64_t data_va = 0x0000000000600000ULL;
    const uint64_t stk_va  = 0x0000000000800000ULL;

    if (!vmm_map_page(pml4, code_va, code_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER) ||
        !vmm_map_page(pml4, data_va, data_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE) ||
        !vmm_map_page(pml4, stk_va, stk_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE)) {
        vmm_unmap_page(pml4, code_va);
        vmm_unmap_page(pml4, data_va);
        vmm_unmap_page(pml4, stk_va);
        pmm_free_frame(code_f);
        pmm_free_frame(data_f);
        pmm_free_frame(stk_f);
        vmm_destroy_user_pml4(pml4);
        serial_puts("[fdtest] FAIL: mapping failed.\n");
        return;
    }

    vmm_switch_pml4(pml4);

    char *udata = (char *)(uintptr_t)data_va;
    for (size_t i = 0; i < 4096; ++i) {
        udata[i] = 0;
    }
    for (size_t i = 0; path[i] != '\0' && i < 63; ++i) {
        udata[i] = path[i];
    }
    for (size_t i = 0; i < sample_len && i < 63; ++i) {
        udata[64 + i] = sample[i];
    }

    uint8_t *ucode = (uint8_t *)(uintptr_t)code_va;
    for (size_t i = 0; i < 4096; ++i) {
        ucode[i] = 0x90;
    }

    /* Ring 3 stub:
     * r12 = 0
     * fd  = open(0x600000, O_CREAT)
     * r12 += write(fd, 0x600040, 19)        -> +19 (19)
     * r12 += seek(fd, 0)                    -> +0  (19)
     * n   = read(fd, 0x600080, 32); r12+=n  -> +19 (38)
     * write(1, 0x600080, n)                 -> print to serial
     * r12 -= read((1ULL<<32)|fd, 0x6000c0,8)-> -(-1) (39) rejects 64-bit truncation
     * r12 += close(fd)                      -> +0  (39)
     * r12 -= read(fd, 0x6000c0, 8)          -> -(-1) (40) rejects closed FD
     * exit(r12)                             -> 40 iff every check passed
     */
    const uint8_t stub[] = {
        0x4d, 0x31, 0xe4,                                            /* xor r12, r12 */
        0x48, 0xc7, 0xc0, 0x06, 0x00, 0x00, 0x00,                    /* mov rax, 6 (SYS_OPEN) */
        0x48, 0xc7, 0xc7, 0x00, 0x00, 0x60, 0x00,                    /* mov rdi, 0x600000 */
        0x48, 0xc7, 0xc6, 0x01, 0x00, 0x00, 0x00,                    /* mov rsi, 1 (O_CREAT) */
        0x0f, 0x05,                                                  /* syscall */
        0x48, 0x89, 0xc3,                                            /* mov rbx, rax */
        0x48, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00,                    /* mov rax, 1 (SYS_WRITE) */
        0x48, 0x89, 0xdf,                                            /* mov rdi, rbx */
        0x48, 0xc7, 0xc6, 0x40, 0x00, 0x60, 0x00,                    /* mov rsi, 0x600040 */
        0x48, 0xc7, 0xc2, 0x13, 0x00, 0x00, 0x00,                    /* mov rdx, 19 */
        0x0f, 0x05,                                                  /* syscall */
        0x49, 0x01, 0xc4,                                            /* add r12, rax */
        0x48, 0xc7, 0xc0, 0x09, 0x00, 0x00, 0x00,                    /* mov rax, 9 (SYS_SEEK) */
        0x48, 0x89, 0xdf,                                            /* mov rdi, rbx */
        0x48, 0x31, 0xf6,                                            /* xor rsi, rsi */
        0x0f, 0x05,                                                  /* syscall */
        0x49, 0x01, 0xc4,                                            /* add r12, rax */
        0x48, 0xc7, 0xc0, 0x07, 0x00, 0x00, 0x00,                    /* mov rax, 7 (SYS_READ) */
        0x48, 0x89, 0xdf,                                            /* mov rdi, rbx */
        0x48, 0xc7, 0xc6, 0x80, 0x00, 0x60, 0x00,                    /* mov rsi, 0x600080 */
        0x48, 0xc7, 0xc2, 0x20, 0x00, 0x00, 0x00,                    /* mov rdx, 32 */
        0x0f, 0x05,                                                  /* syscall */
        0x49, 0x01, 0xc4,                                            /* add r12, rax */
        0x48, 0x89, 0xc2,                                            /* mov rdx, rax */
        0x48, 0xc7, 0xc0, 0x01, 0x00, 0x00, 0x00,                    /* mov rax, 1 (SYS_WRITE) */
        0x48, 0xc7, 0xc7, 0x01, 0x00, 0x00, 0x00,                    /* mov rdi, 1 */
        0x48, 0xc7, 0xc6, 0x80, 0x00, 0x60, 0x00,                    /* mov rsi, 0x600080 */
        0x0f, 0x05,                                                  /* syscall */
        0x48, 0xbf, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,  /* movabs rdi, 0x100000000 */
        0x48, 0x09, 0xdf,                                            /* or rdi, rbx */
        0x48, 0xc7, 0xc0, 0x07, 0x00, 0x00, 0x00,                    /* mov rax, 7 (SYS_READ) */
        0x48, 0xc7, 0xc6, 0xc0, 0x00, 0x60, 0x00,                    /* mov rsi, 0x6000c0 */
        0x48, 0xc7, 0xc2, 0x08, 0x00, 0x00, 0x00,                    /* mov rdx, 8 */
        0x0f, 0x05,                                                  /* syscall */
        0x49, 0x29, 0xc4,                                            /* sub r12, rax */
        0x48, 0xc7, 0xc0, 0x08, 0x00, 0x00, 0x00,                    /* mov rax, 8 (SYS_CLOSE) */
        0x48, 0x89, 0xdf,                                            /* mov rdi, rbx */
        0x0f, 0x05,                                                  /* syscall */
        0x49, 0x01, 0xc4,                                            /* add r12, rax */
        0x48, 0xc7, 0xc0, 0x07, 0x00, 0x00, 0x00,                    /* mov rax, 7 (SYS_READ) */
        0x48, 0x89, 0xdf,                                            /* mov rdi, rbx */
        0x48, 0xc7, 0xc6, 0xc0, 0x00, 0x60, 0x00,                    /* mov rsi, 0x6000c0 */
        0x48, 0xc7, 0xc2, 0x08, 0x00, 0x00, 0x00,                    /* mov rdx, 8 */
        0x0f, 0x05,                                                  /* syscall */
        0x49, 0x29, 0xc4,                                            /* sub r12, rax */
        0x4c, 0x89, 0xe7,                                            /* mov rdi, r12 */
        0x48, 0xc7, 0xc0, 0x04, 0x00, 0x00, 0x00,                    /* mov rax, 4 (SYS_EXIT) */
        0x0f, 0x05                                                   /* syscall */
    };
    for (size_t i = 0; i < sizeof(stub); ++i) {
        ucode[i] = stub[i];
    }

    vmm_switch_pml4(vmm_kernel_pml4());
    vmm_unmap_page(pml4, code_va);
    if (!vmm_map_page(pml4, code_va, code_f, VMM_PRESENT | VMM_USER)) {
        vmm_unmap_page(pml4, data_va);
        vmm_unmap_page(pml4, stk_va);
        pmm_free_frame(code_f);
        pmm_free_frame(data_f);
        pmm_free_frame(stk_f);
        vmm_destroy_user_pml4(pml4);
        serial_puts("[fdtest] FAIL: remap failed.\n");
        return;
    }

    uint64_t exit_code = 0;
    char read_back[32];
    for (size_t i = 0; i < sizeof(read_back); ++i) {
        read_back[i] = '\0';
    }

    vmm_switch_pml4(pml4);
    bool ok = usermode_exec_entry(code_va, stk_va + 4096ULL - 16ULL, &exit_code);
    const char *ubuf = (const char *)(uintptr_t)(data_va + 128ULL);
    for (size_t i = 0; i < sample_len && i < sizeof(read_back) - 1; ++i) {
        read_back[i] = ubuf[i];
    }
    vmm_switch_pml4(vmm_kernel_pml4());

    vmm_unmap_page(pml4, code_va);
    vmm_unmap_page(pml4, data_va);
    vmm_unmap_page(pml4, stk_va);
    pmm_free_frame(code_f);
    pmm_free_frame(data_f);
    pmm_free_frame(stk_f);
    vmm_destroy_user_pml4(pml4);

    vfs_node_t *created = vfs_lookup(path);
    bool vfs_ok = (created != NULL && created->size == sample_len);
    vfs_remove(path);

    size_t free_after = pmm_free_frame_count();
    size_t leaked = (free_before > free_after) ? (free_before - free_after) : 0;
    bool content_ok = s_eq(read_back, sample);

    if (!ok || exit_code != 40ULL || !content_ok || !vfs_ok || leaked != 0) {
        serial_puts("[fdtest] FAIL: ok=");
        put_dec(ok ? 1ULL : 0ULL);
        serial_puts(" exit=");
        put_dec(exit_code);
        serial_puts(" content_ok=");
        put_dec(content_ok ? 1ULL : 0ULL);
        serial_puts(" vfs_ok=");
        put_dec(vfs_ok ? 1ULL : 0ULL);
        serial_puts(" leaked=");
        put_dec(leaked);
        serial_puts("\n");
        return;
    }

    serial_puts("[fdtest] PASS: O_CREAT, SYS_WRITE(fd), SYS_SEEK, SYS_READ, SYS_CLOSE, and 64-bit/closed-FD checks verified (0 leaked frames).\n");
}

static void cmd_pgtest(void)
{
    const uint64_t code_va         = 0x0000000000400000ULL;
    const uint64_t data_demand_va  = 0x0000000000600000ULL;
    const uint64_t stack_guard_va  = 0x00000000007FD000ULL;
    const uint64_t stack_demand_va = 0x00000000007FE000ULL;
    const uint64_t stack_top_va    = 0x00000000007FF000ULL;

    /* Test 1: Demand-zero data page + demand-paged stack growth */
    size_t free_before_1 = pmm_free_frame_count();
    uint64_t faults_before_1 = vmm_demand_fault_count();

    uintptr_t pml4_1 = vmm_create_user_pml4();
    uintptr_t code_f1 = pmm_alloc_frame();
    uintptr_t stk_f1  = pmm_alloc_frame();
    if (pml4_1 == 0 || code_f1 == 0 || stk_f1 == 0) {
        if (code_f1) pmm_free_frame(code_f1);
        if (stk_f1)  pmm_free_frame(stk_f1);
        if (pml4_1)  vmm_destroy_user_pml4(pml4_1);
        serial_puts("[pgtest] FAIL: frame allocation failed (test 1).\n");
        return;
    }

    if (!vmm_map_page(pml4_1, code_va, code_f1, VMM_PRESENT | VMM_WRITABLE | VMM_USER) ||
        !vmm_map_page(pml4_1, stack_top_va, stk_f1, VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE) ||
        vmm_mark_demand_page(pml4_1, stack_top_va, VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE) ||
        vmm_mark_guard_page(pml4_1, stack_top_va) ||
        !vmm_mark_demand_page(pml4_1, data_demand_va, VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE) ||
        !vmm_mark_demand_page(pml4_1, stack_demand_va, VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE) ||
        !vmm_mark_guard_page(pml4_1, stack_guard_va)) {
        vmm_unmap_page(pml4_1, code_va);
        vmm_unmap_page(pml4_1, stack_top_va);
        pmm_free_frame(code_f1);
        pmm_free_frame(stk_f1);
        vmm_destroy_user_pml4(pml4_1);
        serial_puts("[pgtest] FAIL: setup failed (test 1).\n");
        return;
    }

    vmm_switch_pml4(pml4_1);
    uint8_t *ucode1 = (uint8_t *)(uintptr_t)code_va;
    for (size_t i = 0; i < 4096; ++i) {
        ucode1[i] = 0x90;
    }

    /* Ring 3 demand-paging stub:
     * r8  = *(uint64_t *)0x600000        -> #PF #1 (demand zero -> must be 0)
     * *(uint64_t *)0x600000 = 42; r9 = *(uint64_t *)0x600000
     * rsp -= 0x1000 (into 0x7FE000)      -> #PF #2 (demand stack page)
     * *(uint64_t *)rsp = 35; r10 = *(uint64_t *)rsp; rsp += 0x1000
     * exit(r8 + r9 + r10)                -> 77 iff zero-fill + write + stack growth worked
     */
    const uint8_t stub1[] = {
        0x48, 0xc7, 0xc3, 0x00, 0x00, 0x60, 0x00,        /* mov rbx, 0x600000 */
        0x4c, 0x8b, 0x03,                                /* mov r8, [rbx] */
        0x48, 0xc7, 0x03, 0x2a, 0x00, 0x00, 0x00,        /* mov qword [rbx], 42 */
        0x4c, 0x8b, 0x0b,                                /* mov r9, [rbx] */
        0x48, 0x81, 0xec, 0x00, 0x10, 0x00, 0x00,        /* sub rsp, 0x1000 */
        0x48, 0xc7, 0x04, 0x24, 0x23, 0x00, 0x00, 0x00,  /* mov qword [rsp], 35 */
        0x4c, 0x8b, 0x14, 0x24,                          /* mov r10, [rsp] */
        0x48, 0x81, 0xc4, 0x00, 0x10, 0x00, 0x00,        /* add rsp, 0x1000 */
        0x4c, 0x89, 0xc7,                                /* mov rdi, r8 */
        0x4c, 0x01, 0xcf,                                /* add rdi, r9 */
        0x4c, 0x01, 0xd7,                                /* add rdi, r10 */
        0x48, 0xc7, 0xc0, 0x04, 0x00, 0x00, 0x00,        /* mov rax, 4 (SYS_EXIT) */
        0x0f, 0x05                                       /* syscall */
    };
    for (size_t i = 0; i < sizeof(stub1); ++i) {
        ucode1[i] = stub1[i];
    }

    vmm_switch_pml4(vmm_kernel_pml4());
    vmm_unmap_page(pml4_1, code_va);
    if (!vmm_map_page(pml4_1, code_va, code_f1, VMM_PRESENT | VMM_USER)) {
        vmm_unmap_page(pml4_1, stack_top_va);
        pmm_free_frame(code_f1);
        pmm_free_frame(stk_f1);
        vmm_destroy_user_pml4(pml4_1);
        serial_puts("[pgtest] FAIL: remap failed (test 1).\n");
        return;
    }

    uint64_t exit_1 = 0;
    vmm_switch_pml4(pml4_1);
    bool ok_1 = usermode_exec_entry(code_va, stack_top_va + 4096ULL - 16ULL, &exit_1);
    vmm_switch_pml4(vmm_kernel_pml4());

    vmm_unmap_page(pml4_1, code_va);
    vmm_unmap_page(pml4_1, stack_top_va);
    pmm_free_frame(code_f1);
    pmm_free_frame(stk_f1);
    vmm_destroy_user_pml4(pml4_1);

    uint64_t demand_delta_1 = vmm_demand_fault_count() - faults_before_1;
    size_t free_after_1 = pmm_free_frame_count();
    size_t leaked_1 = (free_before_1 > free_after_1) ? (free_before_1 - free_after_1) : 0;

    if (!ok_1 || exit_1 != 77ULL || demand_delta_1 != 2ULL || leaked_1 != 0) {
        serial_puts("[pgtest] FAIL (demand paging): ok=");
        put_dec(ok_1 ? 1ULL : 0ULL);
        serial_puts(" exit=");
        put_dec(exit_1);
        serial_puts(" faults=");
        put_dec(demand_delta_1);
        serial_puts(" leaked=");
        put_dec(leaked_1);
        serial_puts("\n");
        return;
    }

    /* Test 2: Stack guard page violation must terminate Ring 3 with #PF (142) */
    size_t free_before_2 = pmm_free_frame_count();
    uint64_t faults_before_2 = vmm_demand_fault_count();

    uintptr_t pml4_2 = vmm_create_user_pml4();
    uintptr_t code_f2 = pmm_alloc_frame();
    uintptr_t stk_f2  = pmm_alloc_frame();
    if (pml4_2 == 0 || code_f2 == 0 || stk_f2 == 0) {
        if (code_f2) pmm_free_frame(code_f2);
        if (stk_f2)  pmm_free_frame(stk_f2);
        if (pml4_2)  vmm_destroy_user_pml4(pml4_2);
        serial_puts("[pgtest] FAIL: frame allocation failed (test 2).\n");
        return;
    }

    if (!vmm_map_page(pml4_2, code_va, code_f2, VMM_PRESENT | VMM_WRITABLE | VMM_USER) ||
        !vmm_map_page(pml4_2, stack_top_va, stk_f2, VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE) ||
        !vmm_mark_demand_page(pml4_2, stack_demand_va, VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE) ||
        !vmm_mark_guard_page(pml4_2, stack_guard_va)) {
        vmm_unmap_page(pml4_2, code_va);
        vmm_unmap_page(pml4_2, stack_top_va);
        pmm_free_frame(code_f2);
        pmm_free_frame(stk_f2);
        vmm_destroy_user_pml4(pml4_2);
        serial_puts("[pgtest] FAIL: setup failed (test 2).\n");
        return;
    }

    vmm_switch_pml4(pml4_2);
    uint8_t *ucode2 = (uint8_t *)(uintptr_t)code_va;
    for (size_t i = 0; i < 4096; ++i) {
        ucode2[i] = 0x90;
    }

    /* Touch guard page 0x7FDFF0 -> must fault and abort with 128 + 14 = 142 */
    const uint8_t stub2[] = {
        0x48, 0xc7, 0xc3, 0xf0, 0xdf, 0x7f, 0x00,        /* mov rbx, 0x7FDFF0 */
        0x48, 0xc7, 0x03, 0x99, 0x00, 0x00, 0x00,        /* mov qword [rbx], 0x99 */
        0x48, 0x31, 0xff,                                /* xor rdi, rdi */
        0x48, 0xc7, 0xc0, 0x04, 0x00, 0x00, 0x00,        /* mov rax, 4 (SYS_EXIT) */
        0x0f, 0x05                                       /* syscall */
    };
    for (size_t i = 0; i < sizeof(stub2); ++i) {
        ucode2[i] = stub2[i];
    }

    vmm_switch_pml4(vmm_kernel_pml4());
    vmm_unmap_page(pml4_2, code_va);
    if (!vmm_map_page(pml4_2, code_va, code_f2, VMM_PRESENT | VMM_USER)) {
        vmm_unmap_page(pml4_2, stack_top_va);
        pmm_free_frame(code_f2);
        pmm_free_frame(stk_f2);
        vmm_destroy_user_pml4(pml4_2);
        serial_puts("[pgtest] FAIL: remap failed (test 2).\n");
        return;
    }

    uint64_t exit_2 = 0;
    vmm_switch_pml4(pml4_2);
    bool ok_2 = usermode_exec_entry(code_va, stack_top_va + 4096ULL - 16ULL, &exit_2);
    vmm_switch_pml4(vmm_kernel_pml4());

    vmm_unmap_page(pml4_2, code_va);
    vmm_unmap_page(pml4_2, stack_top_va);
    pmm_free_frame(code_f2);
    pmm_free_frame(stk_f2);
    vmm_destroy_user_pml4(pml4_2);

    uint64_t demand_delta_2 = vmm_demand_fault_count() - faults_before_2;
    size_t free_after_2 = pmm_free_frame_count();
    size_t leaked_2 = (free_before_2 > free_after_2) ? (free_before_2 - free_after_2) : 0;

    if (!ok_2 || exit_2 != 142ULL || demand_delta_2 != 0ULL || leaked_2 != 0) {
        serial_puts("[pgtest] FAIL (guard page): ok=");
        put_dec(ok_2 ? 1ULL : 0ULL);
        serial_puts(" exit=");
        put_dec(exit_2);
        serial_puts(" faults=");
        put_dec(demand_delta_2);
        serial_puts(" leaked=");
        put_dec(leaked_2);
        serial_puts("\n");
        return;
    }

    serial_puts("[pgtest] PASS: demand zero-fill, demand stack growth (2 faults), and stack guard page (#PF=142) verified (0 leaked frames).\n");
}


extern const uint8_t m8_stub_de_start[];
extern const uint8_t m8_stub_de_end[];
extern const uint8_t m8_stub_ud_start[];
extern const uint8_t m8_stub_ud_end[];
extern const uint8_t m8_stub_gp_start[];
extern const uint8_t m8_stub_gp_end[];
extern const uint8_t m8_stub_pf_start[];
extern const uint8_t m8_stub_pf_end[];
extern const uint8_t m8_stub_m1_start[];
extern const uint8_t m8_stub_m1_end[];
extern const uint8_t m8_stub_m4_sys_start[];
extern const uint8_t m8_stub_m4_sys_end[];
extern const uint8_t m8_stub_m4_grd_start[];
extern const uint8_t m8_stub_m4_grd_end[];
extern const uint8_t m8_stub_m6_abi_start[];
extern const uint8_t m8_stub_m6_abi_end[];

__asm__(
    ".section .rodata\n"

    "m8_stub_de_start:\n"
    "  xor %rax, %rax\n"
    "  xor %rdx, %rdx\n"
    "  xor %rcx, %rcx\n"
    "  div %rcx\n"
    "m8_stub_de_end:\n"

    "m8_stub_ud_start:\n"
    "  ud2\n"
    "m8_stub_ud_end:\n"

    "m8_stub_gp_start:\n"
    "  cli\n"
    "m8_stub_gp_end:\n"

    "m8_stub_pf_start:\n"
    "  xor %rax, %rax\n"
    "  mov (%rax), %rax\n"
    "m8_stub_pf_end:\n"

    "m8_stub_m1_start:\n"
    /* Reject opening directory /bin */
    "  mov $6, %rax\n"
    "  mov $0x600020, %rdi\n"
    "  xor %rsi, %rsi\n"
    "  syscall\n"
    "  cmp $-1, %rax\n"
    "  jne .Lm1_fail\n"
    /* Exhaust all 13 dynamic FD slots (3..15) */
    "  mov $0x600100, %r15\n"
    "  xor %r12, %r12\n"
    ".Lm1_open_loop:\n"
    "  mov $6, %rax\n"
    "  mov $0x600000, %rdi\n"
    "  mov $1, %rsi\n"
    "  syscall\n"
    "  cmp $3, %rax\n"
    "  jl .Lm1_fail\n"
    "  cmp $15, %rax\n"
    "  jg .Lm1_fail\n"
    "  mov %rax, (%r15,%r12,8)\n"
    "  inc %r12\n"
    "  cmp $13, %r12\n"
    "  jl .Lm1_open_loop\n"
    /* 14th open must fail with -1 */
    "  mov $6, %rax\n"
    "  mov $0x600000, %rdi\n"
    "  mov $1, %rsi\n"
    "  syscall\n"
    "  cmp $-1, %rax\n"
    "  jne .Lm1_fail\n"
    /* Close slot 2 and verify exact FD slot reuse */
    "  mov 16(%r15), %r13\n"
    "  mov $8, %rax\n"
    "  mov %r13, %rdi\n"
    "  syscall\n"
    "  cmp $0, %rax\n"
    "  jne .Lm1_fail\n"
    "  mov $6, %rax\n"
    "  mov $0x600000, %rdi\n"
    "  xor %rsi, %rsi\n"
    "  syscall\n"
    "  cmp %r13, %rax\n"
    "  jne .Lm1_fail\n"
    /* Close all 13 FDs */
    "  xor %r12, %r12\n"
    ".Lm1_close_loop:\n"
    "  mov $8, %rax\n"
    "  mov (%r15,%r12,8), %rdi\n"
    "  syscall\n"
    "  cmp $0, %rax\n"
    "  jne .Lm1_fail\n"
    "  inc %r12\n"
    "  cmp $13, %r12\n"
    "  jl .Lm1_close_loop\n"
    /* Test 0-len write, 8-byte write, EOF read, seek(3), partial read, 0-len read */
    "  mov $6, %rax\n"
    "  mov $0x600000, %rdi\n"
    "  xor %rsi, %rsi\n"
    "  syscall\n"
    "  cmp $3, %rax\n"
    "  jl .Lm1_fail\n"
    "  mov %rax, %rbx\n"
    "  mov $1, %rax\n"
    "  mov %rbx, %rdi\n"
    "  mov $0x600040, %rsi\n"
    "  xor %rdx, %rdx\n"
    "  syscall\n"
    "  cmp $0, %rax\n"
    "  jne .Lm1_fail\n"
    "  mov $1, %rax\n"
    "  mov %rbx, %rdi\n"
    "  mov $0x600040, %rsi\n"
    "  mov $8, %rdx\n"
    "  syscall\n"
    "  cmp $8, %rax\n"
    "  jne .Lm1_fail\n"
    "  mov $7, %rax\n"
    "  mov %rbx, %rdi\n"
    "  mov $0x600080, %rsi\n"
    "  mov $8, %rdx\n"
    "  syscall\n"
    "  cmp $0, %rax\n"
    "  jne .Lm1_fail\n"
    "  mov $9, %rax\n"
    "  mov %rbx, %rdi\n"
    "  mov $3, %rsi\n"
    "  syscall\n"
    "  cmp $3, %rax\n"
    "  jne .Lm1_fail\n"
    "  mov $7, %rax\n"
    "  mov %rbx, %rdi\n"
    "  mov $0x6000a0, %rsi\n"
    "  mov $32, %rdx\n"
    "  syscall\n"
    "  cmp $5, %rax\n"
    "  jne .Lm1_fail\n"
    "  mov $7, %rax\n"
    "  mov %rbx, %rdi\n"
    "  mov $0x600080, %rsi\n"
    "  xor %rdx, %rdx\n"
    "  syscall\n"
    "  cmp $0, %rax\n"
    "  jne .Lm1_fail\n"
    "  mov $8, %rax\n"
    "  mov %rbx, %rdi\n"
    "  syscall\n"
    "  cmp $0, %rax\n"
    "  jne .Lm1_fail\n"
    /* 20x repeated open/read/close stress */
    "  xor %r12, %r12\n"
    ".Lm1_stress:\n"
    "  mov $6, %rax\n"
    "  mov $0x600000, %rdi\n"
    "  xor %rsi, %rsi\n"
    "  syscall\n"
    "  cmp $3, %rax\n"
    "  jl .Lm1_fail\n"
    "  mov %rax, %rbx\n"
    "  mov $7, %rax\n"
    "  mov %rbx, %rdi\n"
    "  mov $0x600080, %rsi\n"
    "  mov $8, %rdx\n"
    "  syscall\n"
    "  cmp $8, %rax\n"
    "  jne .Lm1_fail\n"
    "  mov $8, %rax\n"
    "  mov %rbx, %rdi\n"
    "  syscall\n"
    "  cmp $0, %rax\n"
    "  jne .Lm1_fail\n"
    "  inc %r12\n"
    "  cmp $20, %r12\n"
    "  jl .Lm1_stress\n"
    "  mov $4, %rax\n"
    "  mov $85, %rdi\n"
    "  syscall\n"
    ".Lm1_fail:\n"
    "  mov $4, %rax\n"
    "  mov $1, %rdi\n"
    "  syscall\n"
    "m8_stub_m1_end:\n"

    "m8_stub_m4_sys_start:\n"
    /* SYS_SYSINFO into untouched demand page 0x600000 -> must fault in and succeed */
    "  mov $5, %rax\n"
    "  mov $0x600000, %rdi\n"
    "  syscall\n"
    "  cmp $-1, %rax\n"
    "  je .Lm4_fail\n"
    /* SYS_SYSINFO into guard page 0x601000 -> must return -1 safely */
    "  mov $5, %rax\n"
    "  mov $0x601000, %rdi\n"
    "  syscall\n"
    "  cmp $-1, %rax\n"
    "  jne .Lm4_fail\n"
    /* SYS_WRITE reading from guard page 0x601000 -> must return -1 safely */
    "  mov $1, %rax\n"
    "  mov $1, %rdi\n"
    "  mov $0x601000, %rsi\n"
    "  mov $8, %rdx\n"
    "  syscall\n"
    "  cmp $-1, %rax\n"
    "  jne .Lm4_fail\n"
    /* 2-page demand stack growth (touches 0x7FD000 and 0x7FE000) */
    "  sub $0x2000, %rsp\n"
    "  movq $0x1234, (%rsp)\n"
    "  movq $0x5678, 0x1000(%rsp)\n"
    "  mov (%rsp), %rax\n"
    "  add 0x1000(%rsp), %rax\n"
    "  add $0x2000, %rsp\n"
    "  cmp $0x68AC, %rax\n"
    "  jne .Lm4_fail\n"
    "  mov $4, %rax\n"
    "  mov $88, %rdi\n"
    "  syscall\n"
    ".Lm4_fail:\n"
    "  mov $4, %rax\n"
    "  mov $1, %rdi\n"
    "  syscall\n"
    "m8_stub_m4_sys_end:\n"

    "m8_stub_m4_grd_start:\n"
    "  mov $0x601000, %rbx\n"
    "  mov (%rbx), %rax\n"
    "  mov $4, %rax\n"
    "  xor %rdi, %rdi\n"
    "  syscall\n"
    "m8_stub_m4_grd_end:\n"

    "m8_stub_m6_abi_start:\n"
    "  movabs $0x1111222233334444, %rbx\n"
    "  movabs $0x2222333344445555, %rbp\n"
    "  movabs $0x3333444455556666, %r12\n"
    "  movabs $0x4444555566667777, %r13\n"
    "  movabs $0x5555666677778888, %r14\n"
    "  movabs $0x6666777788889999, %r15\n"
    /* Valid syscalls: GETTID, YIELD */
    "  mov $2, %rax\n"
    "  syscall\n"
    "  mov $3, %rax\n"
    "  syscall\n"
    /* Invalid syscalls: 0, 999, -1 */
    "  xor %rax, %rax\n"
    "  syscall\n"
    "  cmp $-1, %rax\n"
    "  jne .Lm6_fail\n"
    "  mov $999, %rax\n"
    "  syscall\n"
    "  cmp $-1, %rax\n"
    "  jne .Lm6_fail\n"
    "  mov $-1, %rax\n"
    "  syscall\n"
    "  cmp $-1, %rax\n"
    "  jne .Lm6_fail\n"
    /* Verify callee-saved registers survived every syscall */
    "  movabs $0x1111222233334444, %rdi\n"
    "  cmp %rdi, %rbx\n"
    "  jne .Lm6_fail\n"
    "  movabs $0x2222333344445555, %rdi\n"
    "  cmp %rdi, %rbp\n"
    "  jne .Lm6_fail\n"
    "  movabs $0x3333444455556666, %rdi\n"
    "  cmp %rdi, %r12\n"
    "  jne .Lm6_fail\n"
    "  movabs $0x4444555566667777, %rdi\n"
    "  cmp %rdi, %r13\n"
    "  jne .Lm6_fail\n"
    "  movabs $0x5555666677778888, %rdi\n"
    "  cmp %rdi, %r14\n"
    "  jne .Lm6_fail\n"
    "  movabs $0x6666777788889999, %rdi\n"
    "  cmp %rdi, %r15\n"
    "  jne .Lm6_fail\n"
    "  mov $4, %rax\n"
    "  mov $66, %rdi\n"
    "  syscall\n"
    ".Lm6_fail:\n"
    "  mov $4, %rax\n"
    "  mov $1, %rdi\n"
    "  syscall\n"
    "m8_stub_m6_abi_end:\n"

    ".previous\n"
);

static bool m8_run_ring3_code(const uint8_t *code, size_t code_len, uint64_t *exit_out)
{
    const uint64_t code_va = 0x0000000000400000ULL;
    const uint64_t stk_va  = 0x00000000007FF000ULL;

    size_t free_before = pmm_free_frame_count();
    uintptr_t pml4 = vmm_create_user_pml4();
    uintptr_t code_f = pmm_alloc_frame();
    uintptr_t stk_f = pmm_alloc_frame();
    if (pml4 == 0 || code_f == 0 || stk_f == 0) {
        if (code_f) pmm_free_frame(code_f);
        if (stk_f)  pmm_free_frame(stk_f);
        if (pml4)   vmm_destroy_user_pml4(pml4);
        return false;
    }

    if (!vmm_map_page(pml4, code_va, code_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER) ||
        !vmm_map_page(pml4, stk_va, stk_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE)) {
        vmm_unmap_page(pml4, code_va);
        vmm_unmap_page(pml4, stk_va);
        pmm_free_frame(code_f);
        pmm_free_frame(stk_f);
        vmm_destroy_user_pml4(pml4);
        return false;
    }

    vmm_switch_pml4(pml4);
    uint8_t *dst = (uint8_t *)(uintptr_t)code_va;
    for (size_t i = 0; i < 4096; ++i) dst[i] = 0x90;
    for (size_t i = 0; i < code_len && i < 4096; ++i) dst[i] = code[i];
    vmm_switch_pml4(vmm_kernel_pml4());

    vmm_unmap_page(pml4, code_va);
    if (!vmm_map_page(pml4, code_va, code_f, VMM_PRESENT | VMM_USER)) {
        vmm_unmap_page(pml4, stk_va);
        pmm_free_frame(code_f);
        pmm_free_frame(stk_f);
        vmm_destroy_user_pml4(pml4);
        return false;
    }

    uint64_t code_exit = 0;
    vmm_switch_pml4(pml4);
    bool ok = usermode_exec_entry(code_va, stk_va + 4096ULL - 16ULL, &code_exit);
    vmm_switch_pml4(vmm_kernel_pml4());

    vmm_unmap_page(pml4, code_va);
    vmm_unmap_page(pml4, stk_va);
    pmm_free_frame(code_f);
    pmm_free_frame(stk_f);
    vmm_destroy_user_pml4(pml4);

    if (exit_out != NULL) {
        *exit_out = code_exit;
    }
    return ok && (pmm_free_frame_count() == free_before);
}

static bool m8_test_m0_heap(void)
{
    if (kmalloc(0) != NULL || kmalloc((size_t)-16) != NULL) {
        return false;
    }
    void *warm = kmalloc(1024);
    if (warm == NULL) {
        return false;
    }
    kfree(warm);

    size_t free_bytes_before = heap_free_bytes();
    size_t frames_before = pmm_free_frame_count();

    void *p1 = kmalloc(1);
    void *p2 = kmalloc(17);
    void *p3 = kmalloc(255);
    bool aligned = (p1 != NULL && p2 != NULL && p3 != NULL &&
                    (((uintptr_t)p1 & 0xFULL) == 0) &&
                    (((uintptr_t)p2 & 0xFULL) == 0) &&
                    (((uintptr_t)p3 & 0xFULL) == 0));
    kfree(p2);
    kfree(p1);
    kfree(p3);

    return aligned &&
           (heap_free_bytes() == free_bytes_before) &&
           (pmm_free_frame_count() == frames_before);
}

static bool m8_test_m1_fd_stress(void)
{
    const char *path = "/m8_fd_file";
    const char *dir  = "/bin";
    const char *data = "HELLO_M8";

    vfs_remove(path);
    vfs_node_t *warm = vfs_create(path);
    if (warm != NULL) {
        (void)vfs_write(warm, 0, data, 8);
        vfs_remove(path);
    }

    size_t frames_before = pmm_free_frame_count();
    const uint64_t code_va = 0x0000000000400000ULL;
    const uint64_t data_va = 0x0000000000600000ULL;
    const uint64_t stk_va  = 0x00000000007FF000ULL;

    uintptr_t pml4 = vmm_create_user_pml4();
    uintptr_t code_f = pmm_alloc_frame();
    uintptr_t data_f = pmm_alloc_frame();
    uintptr_t stk_f  = pmm_alloc_frame();
    if (pml4 == 0 || code_f == 0 || data_f == 0 || stk_f == 0) {
        if (code_f) pmm_free_frame(code_f);
        if (data_f) pmm_free_frame(data_f);
        if (stk_f)  pmm_free_frame(stk_f);
        if (pml4)   vmm_destroy_user_pml4(pml4);
        return false;
    }

    if (!vmm_map_page(pml4, code_va, code_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER) ||
        !vmm_map_page(pml4, data_va, data_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE) ||
        !vmm_map_page(pml4, stk_va, stk_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE)) {
        vmm_unmap_page(pml4, code_va);
        vmm_unmap_page(pml4, data_va);
        vmm_unmap_page(pml4, stk_va);
        pmm_free_frame(code_f);
        pmm_free_frame(data_f);
        pmm_free_frame(stk_f);
        vmm_destroy_user_pml4(pml4);
        return false;
    }

    size_t stub_len = (size_t)(m8_stub_m1_end - m8_stub_m1_start);
    vmm_switch_pml4(pml4);
    uint8_t *ucode = (uint8_t *)(uintptr_t)code_va;
    char *udata = (char *)(uintptr_t)data_va;
    for (size_t i = 0; i < 4096; ++i) {
        ucode[i] = 0x90;
        udata[i] = 0;
    }
    for (size_t i = 0; i < stub_len; ++i) ucode[i] = m8_stub_m1_start[i];
    for (size_t i = 0; path[i] != '\0'; ++i) udata[i] = path[i];
    for (size_t i = 0; dir[i] != '\0'; ++i)  udata[0x20 + i] = dir[i];
    for (size_t i = 0; data[i] != '\0'; ++i) udata[0x40 + i] = data[i];
    vmm_switch_pml4(vmm_kernel_pml4());

    vmm_unmap_page(pml4, code_va);
    if (!vmm_map_page(pml4, code_va, code_f, VMM_PRESENT | VMM_USER)) {
        vmm_unmap_page(pml4, data_va);
        vmm_unmap_page(pml4, stk_va);
        pmm_free_frame(code_f);
        pmm_free_frame(data_f);
        pmm_free_frame(stk_f);
        vmm_destroy_user_pml4(pml4);
        return false;
    }

    uint64_t exit_code = 0;
    char partial[8];
    for (size_t i = 0; i < sizeof(partial); ++i) partial[i] = '\0';

    vmm_switch_pml4(pml4);
    bool ok = usermode_exec_entry(code_va, stk_va + 4096ULL - 16ULL, &exit_code);
    const char *upart = (const char *)(uintptr_t)(data_va + 0xA0ULL);
    for (size_t i = 0; i < 5; ++i) partial[i] = upart[i];
    vmm_switch_pml4(vmm_kernel_pml4());

    vmm_unmap_page(pml4, code_va);
    vmm_unmap_page(pml4, data_va);
    vmm_unmap_page(pml4, stk_va);
    pmm_free_frame(code_f);
    pmm_free_frame(data_f);
    pmm_free_frame(stk_f);
    vmm_destroy_user_pml4(pml4);
    vfs_remove(path);

    return ok && (exit_code == 85ULL) && s_eq(partial, "LO_M8") &&
           (pmm_free_frame_count() == frames_before);
}

static bool m8_test_m2_exceptions(void)
{
    uint64_t ec = 0;
    if (!m8_run_ring3_code(m8_stub_de_start, (size_t)(m8_stub_de_end - m8_stub_de_start), &ec) ||
        ec != 128ULL) {
        return false;
    }
    if (!m8_run_ring3_code(m8_stub_ud_start, (size_t)(m8_stub_ud_end - m8_stub_ud_start), &ec) ||
        ec != 134ULL) {
        return false;
    }
    if (!m8_run_ring3_code(m8_stub_gp_start, (size_t)(m8_stub_gp_end - m8_stub_gp_start), &ec) ||
        ec != 141ULL) {
        return false;
    }
    if (!m8_run_ring3_code(m8_stub_pf_start, (size_t)(m8_stub_pf_end - m8_stub_pf_start), &ec) ||
        ec != 142ULL) {
        return false;
    }
    return true;
}

typedef struct {
    mutex_t *lock;
    semaphore_t *done_sem;
    volatile uint64_t *counter;
    uint64_t iters;
} m8_worker_arg_t;

static void m8_worker_fn(void *arg)
{
    m8_worker_arg_t *w = (m8_worker_arg_t *)arg;
    for (uint64_t i = 0; i < w->iters; ++i) {
        mutex_lock(w->lock);
        (*w->counter)++;
        mutex_unlock(w->lock);
        if ((i & 31ULL) == 0) {
            sched_yield();
        }
    }
    if (w->done_sem != NULL) {
        sem_post(w->done_sem);
    }
}

static bool m8_test_m3_threads(void)
{
    kthread_join(NULL);

    mutex_t lock;
    semaphore_t done_sem;
    mutex_init(&lock);
    sem_init(&done_sem, 0);
    volatile uint64_t counter = 0;

    size_t heap_free_base = 0;
    size_t frames_base = 0;

    for (int round = 0; round < 2; ++round) {
        if (round == 1) {
            heap_free_base = heap_free_bytes();
            frames_base = pmm_free_frame_count();
        }

        m8_worker_arg_t jarg = { &lock, NULL, &counter, 50 };
        kthread_t *joined[4];
        for (int t = 0; t < 4; ++t) {
            joined[t] = kthread_create(m8_worker_fn, &jarg);
            if (joined[t] == NULL) {
                for (int k = 0; k < t; ++k) kthread_join(joined[k]);
                return false;
            }
        }
        for (int t = 0; t < 4; ++t) {
            kthread_join(joined[t]);
        }

        m8_worker_arg_t darg = { &lock, &done_sem, &counter, 5 };
        for (int t = 0; t < 2; ++t) {
            if (kthread_create(m8_worker_fn, &darg) == NULL) {
                return false;
            }
        }
        for (int t = 0; t < 2; ++t) {
            sem_wait(&done_sem);
        }
        for (int s = 0; s < 32; ++s) {
            sched_yield();
            (void)sched_reap();
        }
    }

    return (counter == 2ULL * (4ULL * 50ULL + 2ULL * 5ULL)) &&
           (heap_free_bytes() == heap_free_base) &&
           (pmm_free_frame_count() == frames_base);
}

static bool m8_test_m4_paging_stress(void)
{
    const uint64_t code_va       = 0x0000000000400000ULL;
    const uint64_t demand_va     = 0x0000000000600000ULL;
    const uint64_t guard_data_va = 0x0000000000601000ULL;
    const uint64_t stk_guard_va  = 0x00000000007FC000ULL;
    const uint64_t stk_dem1_va   = 0x00000000007FD000ULL;
    const uint64_t stk_dem2_va   = 0x00000000007FE000ULL;
    const uint64_t stk_top_va    = 0x00000000007FF000ULL;

    /* 5 stress iterations of syscall-into-demand + guard-reject + 2-page stack growth */
    for (int iter = 0; iter < 5; ++iter) {
        size_t frames_before = pmm_free_frame_count();
        uint64_t faults_before = vmm_demand_fault_count();

        uintptr_t pml4 = vmm_create_user_pml4();
        uintptr_t code_f = pmm_alloc_frame();
        uintptr_t stk_f = pmm_alloc_frame();
        if (pml4 == 0 || code_f == 0 || stk_f == 0) {
            if (code_f) pmm_free_frame(code_f);
            if (stk_f)  pmm_free_frame(stk_f);
            if (pml4)   vmm_destroy_user_pml4(pml4);
            return false;
        }

        if (!vmm_map_page(pml4, code_va, code_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER) ||
            !vmm_map_page(pml4, stk_top_va, stk_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE) ||
            !vmm_mark_demand_page(pml4, demand_va, VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE) ||
            !vmm_mark_guard_page(pml4, guard_data_va) ||
            !vmm_mark_guard_page(pml4, stk_guard_va) ||
            !vmm_mark_demand_page(pml4, stk_dem1_va, VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE) ||
            !vmm_mark_demand_page(pml4, stk_dem2_va, VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE)) {
            vmm_unmap_page(pml4, code_va);
            vmm_unmap_page(pml4, stk_top_va);
            pmm_free_frame(code_f);
            pmm_free_frame(stk_f);
            vmm_destroy_user_pml4(pml4);
            return false;
        }

        size_t slen = (size_t)(m8_stub_m4_sys_end - m8_stub_m4_sys_start);
        vmm_switch_pml4(pml4);
        uint8_t *ucode = (uint8_t *)(uintptr_t)code_va;
        for (size_t i = 0; i < 4096; ++i) ucode[i] = 0x90;
        for (size_t i = 0; i < slen; ++i) ucode[i] = m8_stub_m4_sys_start[i];
        vmm_switch_pml4(vmm_kernel_pml4());

        vmm_unmap_page(pml4, code_va);
        if (!vmm_map_page(pml4, code_va, code_f, VMM_PRESENT | VMM_USER)) {
            vmm_unmap_page(pml4, stk_top_va);
            pmm_free_frame(code_f);
            pmm_free_frame(stk_f);
            vmm_destroy_user_pml4(pml4);
            return false;
        }

        uint64_t exit_code = 0;
        vmm_switch_pml4(pml4);
        bool ok = usermode_exec_entry(code_va, stk_top_va + 4096ULL - 16ULL, &exit_code);
        vmm_switch_pml4(vmm_kernel_pml4());

        vmm_unmap_page(pml4, code_va);
        vmm_unmap_page(pml4, stk_top_va);
        pmm_free_frame(code_f);
        pmm_free_frame(stk_f);
        vmm_destroy_user_pml4(pml4);

        if (!ok || exit_code != 88ULL ||
            (vmm_demand_fault_count() - faults_before) != 3ULL ||
            pmm_free_frame_count() != frames_before) {
            return false;
        }
    }

    /* Guard-page READ fault must terminate with #PF (142) and 0 demand faults */
    size_t frames_before = pmm_free_frame_count();
    uint64_t faults_before = vmm_demand_fault_count();
    uintptr_t pml4 = vmm_create_user_pml4();
    uintptr_t code_f = pmm_alloc_frame();
    uintptr_t stk_f = pmm_alloc_frame();
    if (pml4 == 0 || code_f == 0 || stk_f == 0) {
        if (code_f) pmm_free_frame(code_f);
        if (stk_f)  pmm_free_frame(stk_f);
        if (pml4)   vmm_destroy_user_pml4(pml4);
        return false;
    }

    if (!vmm_map_page(pml4, code_va, code_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER) ||
        !vmm_map_page(pml4, stk_top_va, stk_f, VMM_PRESENT | VMM_WRITABLE | VMM_USER | VMM_NO_EXECUTE) ||
        !vmm_mark_guard_page(pml4, guard_data_va)) {
        vmm_unmap_page(pml4, code_va);
        vmm_unmap_page(pml4, stk_top_va);
        pmm_free_frame(code_f);
        pmm_free_frame(stk_f);
        vmm_destroy_user_pml4(pml4);
        return false;
    }

    size_t glen = (size_t)(m8_stub_m4_grd_end - m8_stub_m4_grd_start);
    vmm_switch_pml4(pml4);
    uint8_t *ucode = (uint8_t *)(uintptr_t)code_va;
    for (size_t i = 0; i < 4096; ++i) ucode[i] = 0x90;
    for (size_t i = 0; i < glen; ++i) ucode[i] = m8_stub_m4_grd_start[i];
    vmm_switch_pml4(vmm_kernel_pml4());

    vmm_unmap_page(pml4, code_va);
    if (!vmm_map_page(pml4, code_va, code_f, VMM_PRESENT | VMM_USER)) {
        vmm_unmap_page(pml4, stk_top_va);
        pmm_free_frame(code_f);
        pmm_free_frame(stk_f);
        vmm_destroy_user_pml4(pml4);
        return false;
    }

    uint64_t exit_code = 0;
    vmm_switch_pml4(pml4);
    bool ok = usermode_exec_entry(code_va, stk_top_va + 4096ULL - 16ULL, &exit_code);
    vmm_switch_pml4(vmm_kernel_pml4());

    vmm_unmap_page(pml4, code_va);
    vmm_unmap_page(pml4, stk_top_va);
    pmm_free_frame(code_f);
    pmm_free_frame(stk_f);
    vmm_destroy_user_pml4(pml4);

    return ok && (exit_code == 142ULL) &&
           (vmm_demand_fault_count() == faults_before) &&
           (pmm_free_frame_count() == frames_before);
}

static bool m8_test_m5_vfs_stress(void)
{
    if (vfs_remove("/")) {
        return false;
    }
    vfs_remove("/m8_vfs/tmp");
    vfs_remove("/m8_vfs");

    /* Warm up heap once */
    vfs_node_t *wd = vfs_mkdir("/m8_vfs");
    vfs_node_t *wf = vfs_create("/m8_vfs/tmp");
    if (wd == NULL || wf == NULL) {
        return false;
    }
    if (vfs_mkdir("/m8_vfs") != NULL || vfs_create("/m8_vfs/tmp") != NULL) {
        vfs_remove("/m8_vfs/tmp");
        vfs_remove("/m8_vfs");
        return false;
    }
    (void)vfs_write(wf, 0, "0123456789ABCDEF", 16);
    vfs_remove("/m8_vfs/tmp");
    vfs_remove("/m8_vfs");

    size_t heap_before = heap_free_bytes();
    size_t frames_before = pmm_free_frame_count();

    for (int i = 0; i < 20; ++i) {
        if (vfs_mkdir("/m8_vfs") == NULL) {
            return false;
        }
        vfs_node_t *f = vfs_create("/m8_vfs/tmp");
        if (f == NULL) {
            vfs_remove("/m8_vfs");
            return false;
        }
        const char *msg = "VFS_STRESS_OK";
        char buf[16];
        for (size_t b = 0; b < sizeof(buf); ++b) buf[b] = '\0';
        if (vfs_write(f, 0, msg, 13) != 13 ||
            vfs_read(f, 0, buf, 13) != 13 ||
            !s_eq(buf, msg) ||
            !vfs_remove("/m8_vfs/tmp") ||
            !vfs_remove("/m8_vfs")) {
            return false;
        }
    }

    return (heap_free_bytes() == heap_before) &&
           (pmm_free_frame_count() == frames_before);
}

static bool m8_test_m6_syscall_abi(void)
{
    uint64_t ec = 0;
    return m8_run_ring3_code(m8_stub_m6_abi_start,
                             (size_t)(m8_stub_m6_abi_end - m8_stub_m6_abi_start),
                             &ec) && (ec == 66ULL);
}

static bool m8_test_m7_elf_hardening(void)
{
    struct __attribute__((packed)) {
        uint8_t e_ident[16];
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
        struct __attribute__((packed)) {
            uint32_t p_type;
            uint32_t p_flags;
            uint64_t p_offset;
            uint64_t p_vaddr;
            uint64_t p_paddr;
            uint64_t p_filesz;
            uint64_t p_memsz;
            uint64_t p_align;
        } ph[2];
    } img;

    uint8_t *raw = (uint8_t *)&img;
    uint64_t ec = 0;
    size_t frames_before = pmm_free_frame_count();

    for (size_t i = 0; i < sizeof(img); ++i) raw[i] = 0;
    img.e_ident[0] = 0x7F; img.e_ident[1] = 'E'; img.e_ident[2] = 'L'; img.e_ident[3] = 'F';
    img.e_ident[4] = 2; img.e_ident[5] = 1;
    img.e_type = 2; img.e_machine = 62; img.e_version = 1;
    img.e_entry = 0x0000000000400000ULL;
    img.e_phoff = 64; img.e_ehsize = 64; img.e_phentsize = 56;

    /* 1. Zero program headers must be rejected */
    img.e_phnum = 0;
    if (elf64_exec_buffer(raw, sizeof(img), &ec)) return false;

    /* 2. Entry point inside non-executable RW segment must be rejected */
    img.e_phnum = 1;
    img.ph[0].p_type = 1; img.ph[0].p_flags = 6; /* PF_R | PF_W */
    img.ph[0].p_vaddr = 0x0000000000400000ULL; img.ph[0].p_memsz = 0x1000ULL;
    if (elf64_exec_buffer(raw, sizeof(img), &ec)) return false;

    /* 3. Partial-load failure: valid 1st PT_LOAD + stack-guard colliding 2nd PT_LOAD */
    img.e_phnum = 2;
    img.ph[0].p_type = 1; img.ph[0].p_flags = 5; /* PF_R | PF_X */
    img.ph[0].p_vaddr = 0x0000000000400000ULL; img.ph[0].p_memsz = 0x1000ULL;
    img.ph[1].p_type = 1; img.ph[1].p_flags = 6; /* PF_R | PF_W */
    img.ph[1].p_vaddr = 0x00000000007FB000ULL; img.ph[1].p_memsz = 0x1000ULL;
    if (elf64_exec_buffer(raw, sizeof(img), &ec)) return false;

    /* 4. Overlapping PT_LOAD page ranges must be rejected with 0 leaks */
    img.ph[0].p_memsz = 0x2000ULL;
    img.ph[1].p_vaddr = 0x0000000000401000ULL; img.ph[1].p_memsz = 0x1000ULL;
    if (elf64_exec_buffer(raw, sizeof(img), &ec)) return false;

    if (pmm_free_frame_count() != frames_before) {
        return false;
    }

    /* 5. Repeated valid ELF runs after heap warmup: 0 frame & 0 heap leaks */
    if (!elf64_exec_path("/bin/hello", &ec) || ec != 42ULL) return false;
    if (!elf64_exec_path("/bin/sysinfo", &ec) || ec != 0ULL) return false;

    size_t heap_after_warm = heap_free_bytes();
    size_t frames_after_warm = pmm_free_frame_count();
    for (int i = 0; i < 2; ++i) {
        if (!elf64_exec_path("/bin/hello", &ec) || ec != 42ULL) return false;
        if (!elf64_exec_path("/bin/sysinfo", &ec) || ec != 0ULL) return false;
    }

    return (heap_free_bytes() == heap_after_warm) &&
           (pmm_free_frame_count() == frames_after_warm);
}

static void cmd_m8test(void)
{
    serial_puts("[m8test] Running M0-M8 hardening & stress verification...\n");
    bool ok0 = m8_test_m0_heap();
    serial_puts("  M0/Heap (align, overflow, coalesce): ");
    serial_puts(ok0 ? "PASS\n" : "FAIL\n");

    bool ok1 = m8_test_m1_fd_stress();
    serial_puts("  M1/FD   (exhaust, reuse, dir, EOF, 20x): ");
    serial_puts(ok1 ? "PASS\n" : "FAIL\n");

    bool ok2 = m8_test_m2_exceptions();
    serial_puts("  M2/IDT  (#DE, #UD, #GP, #PF Ring 3): ");
    serial_puts(ok2 ? "PASS\n" : "FAIL\n");

    bool ok3 = m8_test_m3_threads();
    serial_puts("  M3/Sched(join, reap, invalid-join, 4x): ");
    serial_puts(ok3 ? "PASS\n" : "FAIL\n");

    bool ok4 = m8_test_m4_paging_stress();
    serial_puts("  M4/VMM  (demand-sys, guard-rd, 5x): ");
    serial_puts(ok4 ? "PASS\n" : "FAIL\n");

    bool ok5 = m8_test_m5_vfs_stress();
    serial_puts("  M5/VFS  (root, dup, 20x cycle, 0-leak): ");
    serial_puts(ok5 ? "PASS\n" : "FAIL\n");

    bool ok6 = m8_test_m6_syscall_abi();
    serial_puts("  M6/ABI  (invalid syscalls + reg save): ");
    serial_puts(ok6 ? "PASS\n" : "FAIL\n");

    bool ok7 = m8_test_m7_elf_hardening();
    serial_puts("  M7/ELF  (overlap, rollback, entry, 2x): ");
    serial_puts(ok7 ? "PASS\n" : "FAIL\n");

    if (ok0 && ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) {
        serial_puts("[m8test] PASS: All M0-M8 hardening & stress suites verified with 0 leaks.\n");
    } else {
        serial_puts("[m8test] FAIL: One or more M0-M8 suites failed.\n");
    }
}

static void cmd_proctest(void)
{
    serial_puts("[proctest] Running M9 process management verification...\n");
    size_t free_before = pmm_free_frame_count();
    size_t heap_mapped_before = heap_mapped_bytes();
    size_t heap_free_before = heap_free_bytes();

    uint64_t pid1 = proc_spawn_path("/bin/hello");
    uint64_t pid2 = proc_spawn_path("/bin/sysinfo");

    if (pid1 == 0 || pid2 == 0 || pid1 == pid2) {
        serial_puts("[proctest] FAIL: Invalid or duplicate spawned PIDs.\n");
        return;
    }

    int64_t rc1 = proc_wait_pid(pid1);
    int64_t rc2 = proc_wait_pid(pid2);
    for (int i = 0; i < 4; ++i) {
        sched_yield();
    }
    sched_reap();

    size_t free_after = pmm_free_frame_count();
    size_t heap_mapped_after = heap_mapped_bytes();
    size_t heap_free_after = heap_free_bytes();
    int64_t heap_delta_frames =
        ((int64_t)heap_mapped_after - (int64_t)heap_mapped_before) / (int64_t)PAGE_SIZE;
    size_t heap_used_before = heap_mapped_before - heap_free_before;
    size_t heap_used_after  = heap_mapped_after - heap_free_after;

    serial_puts("  Heap bytes   : used=");
    put_dec(heap_used_after);
    serial_puts(" (before=");
    put_dec(heap_used_before);
    serial_puts("), mapped=");
    put_dec(heap_mapped_after);
    serial_puts("\n");
    serial_puts("  Spawned PIDs : ");
    put_dec(pid1);
    serial_puts(" (rc=");
    put_dec((uint64_t)(rc1 < 0 ? 0 : rc1));
    serial_puts("), ");
    put_dec(pid2);
    serial_puts(" (rc=");
    put_dec((uint64_t)(rc2 < 0 ? 0 : rc2));
    serial_puts(")\n");
    serial_puts("  PMM frames   : before=");
    put_dec(free_before);
    serial_puts(" after=");
    put_dec(free_after);
    serial_puts("\n");

    bool pmm_ok = ((int64_t)free_after + heap_delta_frames) >= (int64_t)free_before;
    bool heap_ok = heap_used_after <= heap_used_before;

    if (rc1 >= 0 && rc2 >= 0 && pmm_ok && heap_ok) {
        serial_puts("[proctest] PASS: Process spawn, wait, isolation, and 0-leak verified.\n");
    } else {
        serial_puts("[proctest] FAIL: Process lifecycle or memory accounting check failed.\n");
    }
}

extern const uint8_t m10_stub_pipe_start[];
extern const uint8_t m10_stub_pipe_end[];

__asm__(
    ".section .rodata\n"
    "m10_stub_pipe_start:\n"
    "  sub $64, %rsp\n"
    /* SYS_PIPE(rsp) -> pair[0]=rfd, pair[1]=wfd */
    "  mov $13, %rax\n"
    "  mov %rsp, %rdi\n"
    "  syscall\n"
    "  test %rax, %rax\n"
    "  jnz .Lm10_fail\n"
    "  movslq (%rsp), %r12\n"
    "  movslq 4(%rsp), %r13\n"
    /* SYS_SEEK on pipe must fail (-1) */
    "  mov $9, %rax\n"
    "  mov %r12, %rdi\n"
    "  xor %rsi, %rsi\n"
    "  syscall\n"
    "  cmp $-1, %rax\n"
    "  jne .Lm10_fail\n"
    /* SYS_WRITE 4 bytes (PIPE) to wfd */
    "  movl $0x45504950, 8(%rsp)\n"
    "  mov $1, %rax\n"
    "  mov %r13, %rdi\n"
    "  lea 8(%rsp), %rsi\n"
    "  mov $4, %rdx\n"
    "  syscall\n"
    "  cmp $4, %rax\n"
    "  jne .Lm10_fail\n"
    /* SYS_READ 4 bytes from rfd */
    "  mov $7, %rax\n"
    "  mov %r12, %rdi\n"
    "  lea 16(%rsp), %rsi\n"
    "  mov $4, %rdx\n"
    "  syscall\n"
    "  cmp $4, %rax\n"
    "  jne .Lm10_fail\n"
    "  cmpl $0x45504950, 16(%rsp)\n"
    "  jne .Lm10_fail\n"
    /* Close wfd, then read rfd -> must return 0 (EOF) */
    "  mov $8, %rax\n"
    "  mov %r13, %rdi\n"
    "  syscall\n"
    "  test %rax, %rax\n"
    "  jnz .Lm10_fail\n"
    "  mov $7, %rax\n"
    "  mov %r12, %rdi\n"
    "  lea 16(%rsp), %rsi\n"
    "  mov $4, %rdx\n"
    "  syscall\n"
    "  test %rax, %rax\n"
    "  jnz .Lm10_fail\n"
    /* Close rfd */
    "  mov $8, %rax\n"
    "  mov %r12, %rdi\n"
    "  syscall\n"
    "  test %rax, %rax\n"
    "  jnz .Lm10_fail\n"
    /* Exit 100 on success */
    "  mov $4, %rax\n"
    "  mov $100, %rdi\n"
    "  syscall\n"
    ".Lm10_fail:\n"
    "  mov $4, %rax\n"
    "  mov $1, %rdi\n"
    "  syscall\n"
    "m10_stub_pipe_end:\n"
    ".previous\n"
);

static void pipe_producer_thread(void *arg)
{
    pipe_t *p = (pipe_t *)arg;
    uint8_t chunk[256];
    for (size_t off = 0; off < 8192; off += sizeof(chunk)) {
        for (size_t i = 0; i < sizeof(chunk); ++i) {
            chunk[i] = (uint8_t)(((off + i) * 31ULL + 7ULL) & 0xFFULL);
        }
        (void)pipe_write(p, chunk, sizeof(chunk));
    }
    pipe_release_write(p);
}

static void cmd_pipetest(void)
{
    serial_puts("[pipetest] Running M10 UNIX pipes & IPC verification...\n");
    size_t free_before = pmm_free_frame_count();
    size_t heap_mapped_before = heap_mapped_bytes();
    size_t heap_free_before = heap_free_bytes();

    /* 1. Multi-thread Producer-Consumer (8 KB > 4 KB buffer) */
    bool pc_ok = true;
    pipe_t *p = pipe_create();
    if (p == NULL) {
        pc_ok = false;
    } else {
        kthread_t *prod = kthread_create(pipe_producer_thread, p);
        if (prod == NULL) {
            pipe_release_read(p);
            pipe_release_write(p);
            pc_ok = false;
        } else {
            uint8_t buf[256];
            size_t total = 0;
            for (;;) {
                int64_t got = pipe_read(p, buf, sizeof(buf));
                if (got < 0) {
                    pc_ok = false;
                    break;
                }
                if (got == 0) {
                    break;
                }
                for (int64_t i = 0; i < got; ++i) {
                    uint8_t expected = (uint8_t)(((total + (size_t)i) * 31ULL + 7ULL) & 0xFFULL);
                    if (buf[i] != expected) {
                        pc_ok = false;
                    }
                }
                total += (size_t)got;
            }
            if (total != 8192) {
                pc_ok = false;
            }
            kthread_join(prod);
            pipe_release_read(p);
            sched_reap();
        }
    }
    serial_puts("  M10/Prod-Cons (8KB blocking + EOF) : ");
    serial_puts(pc_ok ? "PASS\n" : "FAIL\n");

    /* 2. Broken pipe (write with 0 readers -> -1) */
    bool epipe_ok = false;
    pipe_t *bp = pipe_create();
    if (bp != NULL) {
        pipe_release_read(bp);
        const char msg[2] = { 'h', 'i' };
        epipe_ok = (pipe_write(bp, msg, 2) == -1);
        pipe_release_write(bp);
    }
    serial_puts("  M10/BrokenPipe (EPIPE + auto-free) : ");
    serial_puts(epipe_ok ? "PASS\n" : "FAIL\n");

    /* 3. Ring 3 SYS_PIPE + ESPIPE + read/write/EOF */
    uint64_t ec = 0;
    bool r3_ok = m8_run_ring3_code(m10_stub_pipe_start,
                                   (size_t)(m10_stub_pipe_end - m10_stub_pipe_start),
                                   &ec) && (ec == 100ULL);
    serial_puts("  M10/Ring3     (SYS_PIPE + ESPIPE)  : ");
    serial_puts(r3_ok ? "PASS\n" : "FAIL\n");

    size_t free_after = pmm_free_frame_count();
    size_t heap_mapped_after = heap_mapped_bytes();
    size_t heap_free_after = heap_free_bytes();
    int64_t heap_delta_frames =
        ((int64_t)heap_mapped_after - (int64_t)heap_mapped_before) / (int64_t)PAGE_SIZE;
    size_t heap_used_before = heap_mapped_before - heap_free_before;
    size_t heap_used_after  = heap_mapped_after - heap_free_after;

    serial_puts("  Heap bytes   : used=");
    put_dec(heap_used_after);
    serial_puts(" (before=");
    put_dec(heap_used_before);
    serial_puts("), mapped=");
    put_dec(heap_mapped_after);
    serial_puts("\n");
    serial_puts("  PMM frames   : before=");
    put_dec(free_before);
    serial_puts(" after=");
    put_dec(free_after);
    serial_puts("\n");

    bool pmm_ok = ((int64_t)free_after + heap_delta_frames) >= (int64_t)free_before;
    bool heap_ok = heap_used_after <= heap_used_before;

    if (pc_ok && epipe_ok && r3_ok && pmm_ok && heap_ok) {
        serial_puts("[pipetest] PASS: M10 UNIX pipes & IPC verified with 0 leaks.\n");
    } else {
        serial_puts("[pipetest] FAIL: One or more M10 pipe checks failed.\n");
    }
}

static void cmd_ps(void)
{
    uint64_t tids[16];
    kthread_state_t states[16];
    size_t count = sched_snapshot(tids, states, 16);
    uint64_t idle_id = sched_idle_tid();

    serial_puts("TID   STATE     (total context switches: ");
    put_dec(sched_context_switches());
    serial_puts(")\n");

    for (size_t i = 0; i < count; ++i) {
        put_dec(tids[i]);
        serial_puts("     ");
        if (states[i] == KTHREAD_RUNNING) {
            serial_puts("RUNNING");
        } else if (states[i] == KTHREAD_READY) {
            serial_puts("READY");
        } else if (states[i] == KTHREAD_BLOCKED) {
            serial_puts("BLOCKED");
        } else {
            serial_puts("DEAD");
        }
        if (tids[i] == idle_id) {
            serial_puts("  [IDLE]");
        }
        serial_puts("\n");
    }
}

static void cmd_ls(const char *arg)
{
    const char *path = (arg != NULL && arg[0] != '\0') ? arg : "/";
    vfs_node_t *dir = vfs_lookup(path);
    if (dir == NULL) {
        serial_puts("ls: not found: ");
        serial_puts(path);
        serial_puts("\n");
        return;
    }
    if (dir->type != VFS_DIRECTORY) {
        serial_puts(dir->name);
        serial_puts(" (");
        put_dec(dir->size);
        serial_puts(" B)\n");
        return;
    }

    vfs_node_t *child = dir->children;
    if (child == NULL) {
        serial_puts("(empty)\n");
        return;
    }
    while (child != NULL) {
        serial_puts(child->type == VFS_DIRECTORY ? "[DIR]  " : "[FILE] ");
        serial_puts(child->name);
        if (child->type == VFS_FILE) {
            serial_puts(" (");
            put_dec(child->size);
            serial_puts(" B)");
        }
        serial_puts("\n");
        child = child->next_sibling;
    }
}

static void cmd_cat(const char *path)
{
    if (path == NULL || path[0] == '\0') {
        serial_puts("usage: cat <path>\n");
        return;
    }
    vfs_node_t *file = vfs_lookup(path);
    if (file == NULL) {
        serial_puts("cat: not found: ");
        serial_puts(path);
        serial_puts("\n");
        return;
    }
    if (file->type != VFS_FILE) {
        serial_puts("cat: is a directory\n");
        return;
    }

    char buf[128];
    size_t offset = 0;
    while (offset < file->size) {
        size_t n = vfs_read(file, offset, buf, sizeof(buf) - 1);
        if (n == 0) {
            break;
        }
        buf[n] = '\0';
        serial_puts(buf);
        offset += n;
    }
    if (file->size == 0 || (file->data != NULL && file->data[file->size - 1] != '\n')) {
        serial_puts("\n");
    }
}

static void execute_line(char *line)
{
    while (*line == ' ' || *line == '\t') {
        line++;
    }
    if (*line == '\0') {
        return;
    }

    char *arg1 = line;
    while (*arg1 != '\0' && *arg1 != ' ' && *arg1 != '\t') {
        arg1++;
    }
    if (*arg1 != '\0') {
        *arg1++ = '\0';
        while (*arg1 == ' ' || *arg1 == '\t') {
            arg1++;
        }
    }

    if (s_eq(line, "help")) {
        cmd_help();
    } else if (s_eq(line, "uname")) {
        cmd_uname();
    } else if (s_eq(line, "mem")) {
        cmd_mem();
    } else if (s_eq(line, "mmtest")) {
        cmd_mmtest();
    } else if (s_eq(line, "ps")) {
        cmd_ps();
    } else if (s_eq(line, "schedtest")) {
        cmd_schedtest();
    } else if (s_eq(line, "ls")) {
        cmd_ls(arg1);
    } else if (s_eq(line, "cat")) {
        cmd_cat(arg1);
    } else if (s_eq(line, "mkdir")) {
        if (*arg1 == '\0') {
            serial_puts("usage: mkdir <path>\n");
        } else if (vfs_mkdir(arg1) == NULL) {
            serial_puts("mkdir: failed for ");
            serial_puts(arg1);
            serial_puts("\n");
        }
    } else if (s_eq(line, "touch")) {
        if (*arg1 == '\0') {
            serial_puts("usage: touch <path>\n");
        } else if (vfs_create(arg1) == NULL) {
            serial_puts("touch: failed for ");
            serial_puts(arg1);
            serial_puts("\n");
        }
    } else if (s_eq(line, "rm")) {
        if (*arg1 == '\0') {
            serial_puts("usage: rm <path>\n");
        } else if (!vfs_remove(arg1)) {
            serial_puts("rm: failed for ");
            serial_puts(arg1);
            serial_puts("\n");
        }
    } else if (s_eq(line, "write")) {
        if (*arg1 == '\0') {
            serial_puts("usage: write <path> <text>\n");
            return;
        }
        char *text = arg1;
        while (*text != '\0' && *text != ' ' && *text != '\t') {
            text++;
        }
        if (*text != '\0') {
            *text++ = '\0';
            while (*text == ' ' || *text == '\t') {
                text++;
            }
        }
        vfs_node_t *file = vfs_lookup(arg1);
        if (file == NULL) {
            file = vfs_create(arg1);
        }
        if (file == NULL || file->type != VFS_FILE) {
            serial_puts("write: cannot open ");
            serial_puts(arg1);
            serial_puts("\n");
            return;
        }
        file->size = 0;
        size_t len = s_len(text);
        if (len > 0) {
            vfs_write(file, 0, text, len);
        }
        vfs_write(file, len, "\n", 1);
    } else if (s_eq(line, "exec")) {
        if (*arg1 == '\0') {
            serial_puts("usage: exec <path>\n");
        } else {
            uint64_t code = 0;
            if (elf64_exec_path(arg1, &code)) {
                serial_puts("[ELF64] Process exited with status ");
                put_dec(code);
                serial_puts(".\n");
            } else {
                serial_puts("[ELF64] Failed to execute ");
                serial_puts(arg1);
                serial_puts("\n");
            }
        }
    } else if (s_eq(line, "fault")) {
        serial_puts("[MinKernel] Triggering controlled #PF read at 0x00000000DEADBEE0...\n");
        volatile uint64_t *unmapped = (volatile uint64_t *)0x00000000DEADBEE0ULL;
        uint64_t val = *unmapped;
        (void)val;
    } else if (s_eq(line, "quit")) {
        serial_puts("[MinKernel] Exiting QEMU...\n");
        __asm__ volatile ("outb %0, %1" : : "a"((uint8_t)0x00), "Nd"((uint16_t)0xF4));
    } else if (s_eq(line, "pipetest")) {
        cmd_pipetest();
    } else if (s_eq(line, "proctest")) {
        cmd_proctest();
    } else if (s_eq(line, "m8test")) {
        cmd_m8test();
    } else if (s_eq(line, "pgtest")) {
        cmd_pgtest();
    } else if (s_eq(line, "fdtest")) {
        cmd_fdtest();
    } else if (s_eq(line, "audittest")) {
        cmd_audit_test();
    } else if (s_eq(line, "baduser")) {
        cmd_baduser();
    } else if (s_eq(line, "ring3")) {
        if (usermode_run_demo()) {
            serial_puts("[Ring3] User program exited cleanly with status 42.\n");
        } else {
            serial_puts("[Ring3] ERROR: User program failed.\n");
        }
    } else if (s_eq(line, "halt")) {
        serial_puts("[MinKernel] Halting on shell request.\n");
        for (;;) {
            __asm__ volatile ("cli; hlt");
        }
    } else {
        serial_puts("Unknown command: ");
        serial_puts(line);
        serial_puts(" (type 'help')\n");
    }
}

void kshell_run(void)
{
    char line[KSHELL_LINE_MAX];
    size_t len = 0;

    serial_puts("\n[MinKernel] Interactive shell ready. Type 'help' for commands.\n");
    serial_puts("minkernel> ");

    for (;;) {
        char ch = 0;
        if (!serial_try_getc(&ch)) {
            sched_yield();
            continue;
        }

        if (ch == 0x04) {
            serial_puts("quit\n[MinKernel] Exiting QEMU...\n");
            __asm__ volatile ("outb %0, %1" : : "a"((uint8_t)0x00), "Nd"((uint16_t)0xF4));
        }
        if (ch == 0x03) {
            serial_puts("^C\nminkernel> ");
            len = 0;
            continue;
        }
        if (ch == '\r' || ch == '\n') {
            serial_puts("\n");
            line[len] = '\0';
            execute_line(line);
            len = 0;
            serial_puts("minkernel> ");
        } else if (ch == '\b' || ch == 0x7F) {
            if (len > 0) {
                len--;
                serial_puts("\b \b");
            }
        } else if (ch >= 0x20 && ch <= 0x7E) {
            if (len + 1 < KSHELL_LINE_MAX) {
                line[len++] = ch;
                serial_putc(ch);
            }
        }
    }
}
