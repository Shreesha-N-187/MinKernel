#ifndef MIN_KERNEL_PROC_PROC_H
#define MIN_KERNEL_PROC_PROC_H

#include <kernel/fs/vfs.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef uint64_t pid_t;

#define PROC_INVALID_PID   0ULL
#define PROC_MAX_PROCS     32
#define PROC_MAX_FDS       16
#define PROC_FD_MIN_DYN    3
#define PROC_MAX_PAGES     64
#define PROC_KSTACK_SIZE   8192ULL

typedef enum {
    PROC_UNUSED = 0,
    PROC_READY,
    PROC_RUNNING,
    PROC_BLOCKED,
    PROC_ZOMBIE
} proc_state_t;

struct pipe;

typedef enum {
    PROC_FD_NONE = 0,
    PROC_FD_VFS,
    PROC_FD_PIPE_READ,
    PROC_FD_PIPE_WRITE
} proc_fd_kind_t;

typedef struct {
    bool in_use;
    proc_fd_kind_t kind;
    vfs_node_t *node;
    struct pipe *pipe;
    size_t offset;
} proc_fd_entry_t;

typedef struct {
    uint64_t vaddr;
    uintptr_t paddr;
} proc_mapped_page_t;

typedef struct process {
    pid_t pid;
    pid_t ppid;
    proc_state_t state;
    uintptr_t cr3;
    uint64_t kstack_top;
    void *kstack_base;
    int exit_code;
    bool exited;
    bool waited_on;
    volatile bool child_done;
    proc_fd_entry_t fds[PROC_MAX_FDS];
    proc_mapped_page_t mapped[PROC_MAX_PAGES];
    size_t mapped_count;
} process_t;

void proc_init(void);
process_t *proc_create(pid_t ppid, uintptr_t cr3);
process_t *proc_current(void);
process_t *proc_find(pid_t pid);
void proc_set_current(process_t *proc);
void proc_activate_context(process_t *proc);
void proc_fd_reset(process_t *proc);
void proc_mark_zombie(process_t *proc, int exit_code);
int proc_wait(pid_t pid, bool *found_out);
void proc_destroy(process_t *proc);

#endif
