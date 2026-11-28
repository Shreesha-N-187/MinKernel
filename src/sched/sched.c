#include <kernel/mm/heap.h>
#include <kernel/mm/vmm.h>
#include <kernel/proc/proc.h>
#include <kernel/sched/sched.h>

#define KTHREAD_STACK_SIZE 8192ULL

extern void kthread_context_switch(uint64_t *old_rsp, uint64_t new_rsp);
extern void kthread_trampoline(void);

static kthread_t *current_thread = NULL;
static kthread_t *idle_thread = NULL;
static uint64_t next_tid = 1;
static volatile uint64_t switch_count = 0;
static bool sched_active = false;

static inline uint64_t irq_save_disable(void)
{
    uint64_t rflags;
    __asm__ volatile ("pushfq; pop %0; cli" : "=r"(rflags) : : "memory");
    return rflags;
}

static inline void irq_restore(uint64_t rflags)
{
    if ((rflags & (1ULL << 9)) != 0) {
        __asm__ volatile ("sti" : : : "memory");
    }
}

static void kthread_idle_entry(void *arg)
{
    (void)arg;
    for (;;) {
        __asm__ volatile ("sti; hlt" : : : "memory");
        sched_yield();
    }
}

void kthread_entry_wrapper(kthread_entry_t entry, void *arg)
{
    if (entry != NULL) {
        entry(arg);
    }

    uint64_t flags = irq_save_disable();
    if (current_thread != NULL) {
        current_thread->state = KTHREAD_DEAD;
    }
    irq_restore(flags);

    for (;;) {
        sched_yield();
        __asm__ volatile ("hlt");
    }
}

static kthread_t *kthread_alloc_internal(kthread_entry_t entry, void *arg, bool is_idle)
{
    kthread_t *thread = (kthread_t *)kzalloc(sizeof(kthread_t));
    if (thread == NULL) {
        return NULL;
    }

    void *stack = kmalloc(KTHREAD_STACK_SIZE);
    if (stack == NULL) {
        kfree(thread);
        return NULL;
    }

    uintptr_t stack_top = ((uintptr_t)stack + KTHREAD_STACK_SIZE) & ~0xFULL;
    uint64_t *sp = (uint64_t *)stack_top;

    /* Initial frame popped by kthread_context_switch -> ret into kthread_trampoline */
    *(--sp) = (uint64_t)(uintptr_t)kthread_trampoline; /* return RIP */
    *(--sp) = 0;                                       /* RBP */
    *(--sp) = 0;                                       /* RBX */
    *(--sp) = (uint64_t)(uintptr_t)entry;              /* R12 = entry */
    *(--sp) = (uint64_t)(uintptr_t)arg;                /* R13 = arg */
    *(--sp) = 0;                                       /* R14 */
    *(--sp) = 0;                                       /* R15 */

    thread->tid = next_tid++;
    thread->state = KTHREAD_READY;
    thread->is_idle = is_idle;
    thread->rsp = (uint64_t)(uintptr_t)sp;
    thread->stack_base = stack;
    thread->stack_size = KTHREAD_STACK_SIZE;
    thread->proc = NULL;

    thread->next = current_thread->next;
    current_thread->next = thread;
    return thread;
}

bool sched_init(void)
{
    kthread_t *boot = (kthread_t *)kzalloc(sizeof(kthread_t));
    if (boot == NULL) {
        return false;
    }

    boot->tid = 0;
    boot->state = KTHREAD_RUNNING;
    boot->is_idle = false;
    boot->rsp = 0;
    boot->stack_base = NULL;
    boot->stack_size = 0;
    boot->proc = NULL;
    boot->next = boot;

    current_thread = boot;
    next_tid = 1;
    switch_count = 0;

    idle_thread = kthread_alloc_internal(kthread_idle_entry, NULL, true);
    if (idle_thread == NULL) {
        kfree(boot);
        current_thread = NULL;
        return false;
    }

    sched_active = true;
    return true;
}

kthread_t *kthread_create(kthread_entry_t entry, void *arg)
{
    if (!sched_active || entry == NULL) {
        return NULL;
    }

    uint64_t flags = irq_save_disable();
    kthread_t *thread = kthread_alloc_internal(entry, arg, false);
    irq_restore(flags);
    return thread;
}

static void schedule_locked(void)
{
    if (!sched_active || current_thread == NULL) {
        return;
    }

    kthread_t *prev = current_thread;
    kthread_t *candidate = prev->next;
    kthread_t *chosen = NULL;

    /* 1. Prefer any runnable non-idle thread in round-robin order */
    while (candidate != prev) {
        if (!candidate->is_idle && candidate->state == KTHREAD_READY) {
            chosen = candidate;
            break;
        }
        candidate = candidate->next;
    }

    /* 2. If none found and prev is no longer runnable, fall back to idle thread */
    if (chosen == NULL) {
        if (!prev->is_idle && prev->state == KTHREAD_RUNNING) {
            return;
        }
        if (idle_thread != NULL && prev != idle_thread && idle_thread->state == KTHREAD_READY) {
            chosen = idle_thread;
        } else {
            return;
        }
    }

    if (prev->state == KTHREAD_RUNNING) {
        prev->state = KTHREAD_READY;
    }
    chosen->state = KTHREAD_RUNNING;
    current_thread = chosen;
    switch_count++;

    if (prev->proc == NULL) {
        uintptr_t cur_cr3 = 0;
        __asm__ volatile ("mov %%cr3, %0" : "=r"(cur_cr3));
        prev->saved_cr3 = cur_cr3;
    }

    if (chosen->proc != NULL) {
        proc_activate_context(chosen->proc);
    } else {
        proc_set_current(NULL);
        uintptr_t target_cr3 = (chosen->saved_cr3 != 0) ? chosen->saved_cr3 : vmm_kernel_pml4();
        vmm_switch_pml4(target_cr3);
    }

    kthread_context_switch(&prev->rsp, chosen->rsp);
}

void sched_yield(void)
{
    uint64_t flags = irq_save_disable();
    schedule_locked();
    irq_restore(flags);
}

static bool thread_present_locked(const kthread_t *target)
{
    if (current_thread == NULL || target == NULL) {
        return false;
    }
    kthread_t *iter = current_thread;
    do {
        if (iter == target) {
            return true;
        }
        iter = iter->next;
    } while (iter != current_thread);
    return false;
}

void sched_on_tick(void)
{
    if (!sched_active || current_thread == NULL) {
        return;
    }
    uint64_t flags = irq_save_disable();
    schedule_locked();
    irq_restore(flags);
}

void kthread_join(kthread_t *thread)
{
    if (!sched_active || current_thread == NULL || thread == NULL || thread == current_thread) {
        return;
    }

    uint64_t flags = irq_save_disable();
    if (!thread_present_locked(thread) || thread->is_idle || thread->joining || thread->joined) {
        irq_restore(flags);
        return;
    }
    thread->joining = true;
    irq_restore(flags);

    for (;;) {
        flags = irq_save_disable();
        bool still_present = thread_present_locked(thread);
        bool done = still_present && (thread->state == KTHREAD_DEAD) && (current_thread != thread);
        irq_restore(flags);

        if (!still_present) {
            return;
        }
        if (done) {
            break;
        }
        sched_yield();
    }

    flags = irq_save_disable();
    kthread_t *prev = current_thread;
    kthread_t *curr = prev->next;
    void *stack = NULL;
    kthread_t *target_tcb = NULL;

    while (curr != current_thread) {
        if (curr == thread) {
            prev->next = curr->next;
            curr->joined = true;
            curr->joining = false;
            stack = curr->stack_base;
            target_tcb = curr;
            break;
        }
        prev = curr;
        curr = curr->next;
    }
    irq_restore(flags);

    if (target_tcb != NULL) {
        kfree(stack);
        kfree(target_tcb);
    }
}

size_t sched_reap(void)
{
    if (!sched_active || current_thread == NULL) {
        return 0;
    }

    size_t reaped = 0;
    uint64_t flags = irq_save_disable();

    kthread_t *prev = current_thread;
    kthread_t *curr = prev->next;

    while (curr != current_thread) {
        kthread_t *next = curr->next;
        if (!curr->is_idle &&
            !curr->joining &&
            !curr->joined &&
            curr != current_thread &&
            curr->state == KTHREAD_DEAD) {
            prev->next = next;
            void *stack = curr->stack_base;
            kthread_t *dead_tcb = curr;
            irq_restore(flags);

            kfree(stack);
            kfree(dead_tcb);
            reaped++;

            flags = irq_save_disable();
            prev = current_thread;
            curr = prev->next;
            continue;
        }
        prev = curr;
        curr = next;
    }

    irq_restore(flags);
    return reaped;
}

uint64_t sched_current_tid(void)
{
    return (current_thread != NULL) ? current_thread->tid : 0;
}

uint64_t sched_idle_tid(void)
{
    return (idle_thread != NULL) ? idle_thread->tid : 0;
}

uint64_t sched_context_switches(void)
{
    return switch_count;
}

size_t sched_snapshot(uint64_t *tids, kthread_state_t *states, size_t max_entries)
{
    if (!sched_active || current_thread == NULL || tids == NULL || states == NULL || max_entries == 0) {
        return 0;
    }

    uint64_t flags = irq_save_disable();
    size_t count = 0;
    kthread_t *iter = current_thread;
    do {
        tids[count] = iter->tid;
        states[count] = iter->state;
        count++;
        iter = iter->next;
    } while (iter != current_thread && count < max_entries);

    irq_restore(flags);
    return count;
}

void kthread_set_process(kthread_t *thread, struct process *proc)
{
    if (thread != NULL) {
        thread->proc = proc;
    }
}

struct process *kthread_current_process(void)
{
    return (current_thread != NULL) ? current_thread->proc : NULL;
}
