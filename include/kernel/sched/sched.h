#ifndef MIN_KERNEL_SCHED_SCHED_H
#define MIN_KERNEL_SCHED_SCHED_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct process;

typedef enum {
    KTHREAD_READY = 0,
    KTHREAD_RUNNING,
    KTHREAD_BLOCKED,
    KTHREAD_DEAD
} kthread_state_t;

typedef void (*kthread_entry_t)(void *arg);

typedef struct kthread {
    uint64_t tid;
    kthread_state_t state;
    bool is_idle;
    bool joining;
    bool joined;
    uint64_t rsp;
    uintptr_t saved_cr3;
    struct process *proc;
    void *stack_base;
    size_t stack_size;
    struct kthread *next;
} kthread_t;

bool sched_init(void);
kthread_t *kthread_create(kthread_entry_t entry, void *arg);
void sched_yield(void);
void sched_on_tick(void);
void kthread_join(kthread_t *thread);
size_t sched_reap(void);
uint64_t sched_current_tid(void);
uint64_t sched_idle_tid(void);
uint64_t sched_context_switches(void);
size_t sched_snapshot(uint64_t *tids, kthread_state_t *states, size_t max_entries);
void kthread_set_process(kthread_t *thread, struct process *proc);
struct process *kthread_current_process(void);

#endif
