#ifndef MIN_KERNEL_ARCH_X86_64_SYSCALL_H
#define MIN_KERNEL_ARCH_X86_64_SYSCALL_H

#include <stdbool.h>
#include <stdint.h>

#define SYS_WRITE   1ULL
#define SYS_GETTID  2ULL
#define SYS_YIELD   3ULL
#define SYS_EXIT    4ULL
#define SYS_SYSINFO 5ULL
#define SYS_OPEN    6ULL
#define SYS_READ    7ULL
#define SYS_CLOSE   8ULL
#define SYS_SEEK    9ULL
#define SYS_SPAWN   10ULL
#define SYS_WAIT    11ULL
#define SYS_GETPID  12ULL
#define SYS_PIPE    13ULL

#define O_CREAT     0x1ULL

typedef struct {
    uint64_t ticks;
    uint64_t free_frames;
    uint64_t total_frames;
    uint64_t ctx_switches;
} k_sysinfo_t;

void syscall_init(void);
struct process;

bool usermode_exec_entry(uint64_t user_rip, uint64_t user_rsp, uint64_t *exit_code_out);
bool usermode_exec_process(struct process *proc, uint64_t user_rip, uint64_t user_rsp, uint64_t *exit_code_out);
uint64_t proc_spawn_path(const char *path);
int64_t proc_wait_pid(uint64_t pid);
bool usermode_run_demo(void);
__attribute__((noreturn)) void usermode_abort_from_fault(uint64_t vector);

#endif
