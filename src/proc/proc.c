#include <kernel/arch/x86_64/gdt.h>
#include <kernel/arch/x86_64/syscall.h>
#include <kernel/mm/heap.h>
#include <kernel/mm/pmm.h>
#include <kernel/mm/vmm.h>
#include <kernel/proc/proc.h>
#include <kernel/ipc/pipe.h>
#include <kernel/sched/sched.h>

extern uint64_t syscall_kernel_rsp;

static process_t proc_table[PROC_MAX_PROCS];
static process_t *active_proc = NULL;
static pid_t next_pid = 1;

static inline uint64_t proc_irq_save(void)
{
    uint64_t rflags = 0;
    __asm__ volatile ("pushfq; pop %0; cli" : "=r"(rflags) : : "memory");
    return rflags;
}

static inline void proc_irq_restore(uint64_t rflags)
{
    if ((rflags & (1ULL << 9)) != 0) {
        __asm__ volatile ("sti" : : : "memory");
    }
}

void proc_fd_reset(process_t *proc)
{
    if (proc == NULL) {
        return;
    }
    for (int i = 0; i < PROC_MAX_FDS; ++i) {
        if (proc->fds[i].in_use && proc->fds[i].pipe != NULL) {
            if (proc->fds[i].kind == PROC_FD_PIPE_READ) {
                pipe_release_read(proc->fds[i].pipe);
            } else if (proc->fds[i].kind == PROC_FD_PIPE_WRITE) {
                pipe_release_write(proc->fds[i].pipe);
            }
        }
        proc->fds[i].in_use = false;
        proc->fds[i].kind = PROC_FD_NONE;
        proc->fds[i].node = NULL;
        proc->fds[i].pipe = NULL;
        proc->fds[i].offset = 0;
    }
}

void proc_init(void)
{
    for (int i = 0; i < PROC_MAX_PROCS; ++i) {
        proc_table[i].pid = PROC_INVALID_PID;
        proc_table[i].ppid = PROC_INVALID_PID;
        proc_table[i].state = PROC_UNUSED;
        proc_table[i].cr3 = 0;
        proc_table[i].kstack_top = 0;
        proc_table[i].kstack_base = NULL;
        proc_table[i].exit_code = 0;
        proc_table[i].exited = false;
        proc_table[i].waited_on = false;
        proc_table[i].child_done = false;
        proc_table[i].mapped_count = 0;
        proc_fd_reset(&proc_table[i]);
    }
    active_proc = NULL;
    next_pid = 1;
}

process_t *proc_create(pid_t ppid, uintptr_t cr3)
{
    if (cr3 == 0) {
        return NULL;
    }

    uint64_t flags = proc_irq_save();
    process_t *slot = NULL;
    for (int i = 0; i < PROC_MAX_PROCS; ++i) {
        if (proc_table[i].state == PROC_UNUSED) {
            slot = &proc_table[i];
            slot->state = PROC_READY;
            break;
        }
    }

    if (slot == NULL) {
        proc_irq_restore(flags);
        return NULL;
    }

    void *kstack = kmalloc(PROC_KSTACK_SIZE);
    if (kstack == NULL) {
        slot->state = PROC_UNUSED;
        proc_irq_restore(flags);
        return NULL;
    }

    slot->pid = next_pid++;
    slot->ppid = ppid;
    slot->state = PROC_READY;
    slot->cr3 = cr3 & VMM_ADDR_MASK;
    slot->kstack_base = kstack;
    slot->kstack_top = (((uint64_t)(uintptr_t)kstack + PROC_KSTACK_SIZE) & ~0xFULL);
    slot->exit_code = 0;
    slot->exited = false;
    slot->waited_on = false;
    slot->child_done = false;
    slot->mapped_count = 0;
    proc_fd_reset(slot);

    proc_irq_restore(flags);
    return slot;
}

process_t *proc_current(void)
{
    return active_proc;
}

process_t *proc_find(pid_t pid)
{
    if (pid == PROC_INVALID_PID) {
        return NULL;
    }
    for (int i = 0; i < PROC_MAX_PROCS; ++i) {
        if (proc_table[i].state != PROC_UNUSED && proc_table[i].pid == pid) {
            return &proc_table[i];
        }
    }
    return NULL;
}

void proc_set_current(process_t *proc)
{
    active_proc = proc;
}

void proc_activate_context(process_t *proc)
{
    if (proc == NULL || proc->state == PROC_UNUSED) {
        return;
    }

    active_proc = proc;
    if (proc->kstack_top != 0) {
        syscall_kernel_rsp = proc->kstack_top;
        tss_set_rsp0(proc->kstack_top);
    }
    if (proc->cr3 != 0) {
        vmm_switch_pml4(proc->cr3);
    }
}

void proc_mark_zombie(process_t *proc, int exit_code)
{
    if (proc == NULL || proc->state == PROC_UNUSED) {
        return;
    }

    uint64_t flags = proc_irq_save();
    proc_fd_reset(proc);
    proc->exit_code = exit_code;
    proc->exited = true;
    proc->state = PROC_ZOMBIE;
    proc->child_done = true;
    proc_irq_restore(flags);
}

void proc_destroy(process_t *proc)
{
    if (proc == NULL || proc->state == PROC_UNUSED) {
        return;
    }

    uint64_t flags = proc_irq_save();
    uintptr_t cr3 = proc->cr3;
    size_t count = proc->mapped_count;
    proc_mapped_page_t pages[PROC_MAX_PAGES];
    if (count > PROC_MAX_PAGES) {
        count = PROC_MAX_PAGES;
    }
    for (size_t i = 0; i < count; ++i) {
        pages[i] = proc->mapped[i];
    }
    void *kstack = proc->kstack_base;
    proc->mapped_count = 0;
    proc->kstack_base = NULL;
    proc->kstack_top = 0;
    proc->cr3 = 0;
    proc->pid = PROC_INVALID_PID;
    proc->ppid = PROC_INVALID_PID;
    proc->state = PROC_UNUSED;
    proc_irq_restore(flags);

    if (cr3 != 0) {
        vmm_switch_pml4(vmm_kernel_pml4());
        for (size_t i = 0; i < count; ++i) {
            vmm_unmap_page(cr3, pages[i].vaddr);
            if (pages[i].paddr != 0) {
                pmm_free_frame(pages[i].paddr);
            }
        }
        vmm_destroy_user_pml4(cr3);
    }

    if (kstack != NULL) {
        kfree(kstack);
    }
}

int proc_wait(pid_t pid, bool *found_out)
{
    if (found_out != NULL) {
        *found_out = false;
    }

    process_t *child = proc_find(pid);
    if (child == NULL || child->state == PROC_UNUSED) {
        return -1;
    }

    if (found_out != NULL) {
        *found_out = true;
    }

    while (!child->child_done && child->state != PROC_ZOMBIE && child->state != PROC_UNUSED) {
        sched_yield();
    }

    if (child->state == PROC_UNUSED) {
        return 0;
    }

    int code = child->exit_code;
    child->waited_on = true;
    proc_destroy(child);
    return code;
}
