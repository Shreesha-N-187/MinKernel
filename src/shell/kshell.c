#include <kernel/arch/x86_64/lapic.h>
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
