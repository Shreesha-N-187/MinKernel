#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <limine.h>
#include <kernel/arch/x86_64/exceptions.h>
#include <kernel/arch/x86_64/gdt.h>
#include <kernel/arch/x86_64/irq.h>
#include <kernel/arch/x86_64/lapic.h>
#include <kernel/arch/x86_64/syscall.h>
#include <kernel/drivers/serial.h>
#include <kernel/fs/vfs.h>
#include <kernel/mm/heap.h>
#include <kernel/mm/pmm.h>
#include <kernel/mm/vmm.h>
#include <kernel/sched/sched.h>
#include <kernel/shell/kshell.h>

extern const uint8_t _binary_hello_elf_start[];
extern const uint8_t _binary_hello_elf_end[];
extern const uint8_t _binary_sysinfo_elf_start[];
extern const uint8_t _binary_sysinfo_elf_end[];

__attribute__((used, section(".limine_requests_start"), aligned(8)))
static volatile uint64_t limine_requests_start_marker[] = LIMINE_REQUESTS_START_MARKER;

__attribute__((used, section(".limine_requests"), aligned(8)))
static volatile uint64_t limine_base_revision[] = LIMINE_BASE_REVISION(6);

__attribute__((used, section(".limine_requests"), aligned(8)))
static volatile struct limine_bootloader_info_request bootloader_info_request = {
    .id = LIMINE_BOOTLOADER_INFO_REQUEST_ID,
    .revision = 0,
    .response = NULL
};

__attribute__((used, section(".limine_requests"), aligned(8)))
static volatile struct limine_hhdm_request hhdm_request = {
    .id = LIMINE_HHDM_REQUEST_ID,
    .revision = 0,
    .response = NULL
};

__attribute__((used, section(".limine_requests"), aligned(8)))
static volatile struct limine_memmap_request memmap_request = {
    .id = LIMINE_MEMMAP_REQUEST_ID,
    .revision = 0,
    .response = NULL
};

__attribute__((used, section(".limine_requests"), aligned(8)))
static volatile struct limine_executable_address_request exec_addr_request = {
    .id = LIMINE_EXECUTABLE_ADDRESS_REQUEST_ID,
    .revision = 0,
    .response = NULL
};

__attribute__((used, section(".limine_requests_end"), aligned(8)))
static volatile uint64_t limine_requests_end_marker[] = LIMINE_REQUESTS_END_MARKER;

static void halt_forever(void)
{
    for (;;) {
        __asm__ volatile ("cli; hlt");
    }
}

static uint16_t read_cs(void)
{
    uint16_t cs;
    __asm__ volatile ("mov %%cs, %0" : "=r"(cs));
    return cs;
}

static uint64_t read_cr3(void)
{
    uint64_t cr3;
    __asm__ volatile ("mov %%cr3, %0" : "=r"(cr3));
    return cr3;
}

static void serial_put_hex64(uint64_t val)
{
    static const char hex[] = "0123456789ABCDEF";
    char buf[19];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 16; ++i) {
        buf[2 + i] = hex[(val >> ((15 - i) * 4)) & 0xF];
    }
    buf[18] = '\0';
    serial_puts(buf);
}

static void serial_put_dec(uint64_t val)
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

static size_t str_len(const char *s)
{
    size_t n = 0;
    while (s[n] != '\0') {
        n++;
    }
    return n;
}

static void idle_reaper_thread(void *arg)
{
    (void)arg;
    for (;;) {
        (void)sched_reap();
        __asm__ volatile ("hlt");
    }
}

void kernel_main(void)
{
    if (!serial_init()) {
        halt_forever();
    }

    serial_puts("\n[MinKernel] Boot entry reached in 64-bit long mode.\n");

    if (!LIMINE_BASE_REVISION_SUPPORTED(limine_base_revision)) {
        serial_puts("[MinKernel] ERROR: Requested Limine Base Revision 6 not supported.\n");
        halt_forever();
    }

    serial_puts("[MinKernel] Limine Base Revision 6 confirmed.\n");

    if (bootloader_info_request.response != NULL) {
        serial_puts("[MinKernel] Bootloader: ");
        serial_puts(bootloader_info_request.response->name);
        serial_puts(" ");
        serial_puts(bootloader_info_request.response->version);
        serial_puts("\n");
    }

    gdt_init();
    if (read_cs() != X86_64_KERNEL_CODE_SELECTOR) {
        serial_puts("[MinKernel] ERROR: CS reload verification failed.\n");
        halt_forever();
    }
    serial_puts("[MinKernel] Kernel GDT installed (CS=0x08, DS/SS=0x10).\n");

    x86_exceptions_init();
    serial_puts("[MinKernel] Kernel IDT installed (vectors 0-31).\n");

    if (hhdm_request.response == NULL ||
        memmap_request.response == NULL ||
        exec_addr_request.response == NULL) {
        serial_puts("[MinKernel] ERROR: Missing Limine memory/executable response.\n");
        halt_forever();
    }

    uint64_t hhdm_offset = hhdm_request.response->offset;
    if (!pmm_init(memmap_request.response, hhdm_offset)) {
        serial_puts("[MinKernel] ERROR: PMM initialization failed.\n");
        halt_forever();
    }

    serial_puts("[MinKernel] PMM initialized: free=");
    serial_put_dec(pmm_free_frame_count());
    serial_puts("/");
    serial_put_dec(pmm_total_frame_count());
    serial_puts(" frames\n");

    if (!vmm_init(memmap_request.response, exec_addr_request.response, hhdm_offset)) {
        serial_puts("[MinKernel] ERROR: VMM initialization failed.\n");
        halt_forever();
    }

    uintptr_t active_pml4 = (uintptr_t)(read_cr3() & VMM_ADDR_MASK);
    if (active_pml4 != vmm_kernel_pml4()) {
        serial_puts("[MinKernel] ERROR: CR3 does not match kernel PML4.\n");
        halt_forever();
    }
    serial_puts("[MinKernel] VMM active: CR3=");
    serial_put_hex64(active_pml4);
    serial_puts("\n");

    if (!heap_init(4)) {
        serial_puts("[MinKernel] ERROR: Heap initialization failed.\n");
        halt_forever();
    }
    serial_puts("[MinKernel] Heap active: mapped=");
    serial_put_dec(heap_mapped_bytes());
    serial_puts(" B, free=");
    serial_put_dec(heap_free_bytes());
    serial_puts(" B\n");

    if (!irq_init()) {
        serial_puts("[MinKernel] ERROR: PIC/IRQ initialization failed.\n");
        halt_forever();
    }

    if (!lapic_init()) {
        serial_puts("[MinKernel] ERROR: Local APIC initialization failed.\n");
        halt_forever();
    }

    if (!sched_init()) {
        serial_puts("[MinKernel] ERROR: Scheduler initialization failed.\n");
        halt_forever();
    }

    if (kthread_create(idle_reaper_thread, NULL) == NULL) {
        serial_puts("[MinKernel] ERROR: Failed to spawn idle reaper thread.\n");
        halt_forever();
    }

    syscall_init();
    lapic_timer_init(100U);
    __asm__ volatile ("sti");

    if (!vfs_init()) {
        serial_puts("[MinKernel] ERROR: VFS initialization failed.\n");
        halt_forever();
    }

    vfs_mkdir("/etc");
    vfs_mkdir("/var");
    vfs_mkdir("/var/log");

    vfs_node_t *motd = vfs_create("/etc/motd");
    const char *banner = "Welcome to MinKernel x86-64 (VFS/ramfs online)!\n";
    if (motd != NULL) {
        vfs_write(motd, 0, banner, str_len(banner));
    }

    vfs_node_t *boot_log = vfs_create("/var/log/boot.log");
    const char *log1 = "[0.01] PMM, VMM, Heap, and LAPIC Timer initialized.\n";
    const char *log2 = "[0.02] Preemptive scheduler, mutexes, and ramfs mounted.\n";
    if (boot_log != NULL) {
        size_t w1 = vfs_write(boot_log, 0, log1, str_len(log1));
        vfs_write(boot_log, w1, log2, str_len(log2));
    }

    vfs_mkdir("/bin");
    vfs_node_t *hello_bin = vfs_create("/bin/hello");
    size_t hello_size = (size_t)((uintptr_t)_binary_hello_elf_end - (uintptr_t)_binary_hello_elf_start);
    if (hello_bin != NULL && hello_size > 0) {
        vfs_write(hello_bin, 0, _binary_hello_elf_start, hello_size);
    }

    vfs_node_t *sysinfo_bin = vfs_create("/bin/sysinfo");
    size_t sysinfo_size = (size_t)((uintptr_t)_binary_sysinfo_elf_end - (uintptr_t)_binary_sysinfo_elf_start);
    if (sysinfo_bin != NULL && sysinfo_size > 0) {
        vfs_write(sysinfo_bin, 0, _binary_sysinfo_elf_start, sysinfo_size);
    }

    kshell_run();
    halt_forever();
}
