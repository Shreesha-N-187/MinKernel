#include <kernel/mm/heap.h>
#include <kernel/sched/sched.h>

#define KTHREAD_STACK_SIZE 8192ULL

extern void kthread_context_switch(uint64_t *old_rsp, uint64_t new_rsp);
extern void kthread_trampoline(void);

static kthread_t *current_thread = NULL;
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

bool sched_init(void)
{
    kthread_t *boot = (kthread_t *)kzalloc(sizeof(kthread_t));
    if (boot == NULL) {
        return false;
    }

    boot->tid = 0;
    boot->state = KTHREAD_RUNNING;
    boot->rsp = 0;
    boot->stack_base = NULL;
    boot->stack_size = 0;
    boot->next = boot;

    current_thread = boot;
    next_tid = 1;
    switch_count = 0;
    sched_active = true;
    return true;
}

kthread_t *kthread_create(kthread_entry_t entry, void *arg)
{
    if (!sched_active || entry == NULL) {
        return NULL;
    }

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

    uint64_t flags = irq_save_disable();

    thread->tid = next_tid++;
    thread->state = KTHREAD_READY;
    thread->rsp = (uint64_t)(uintptr_t)sp;
    thread->stack_base = stack;
    thread->stack_size = KTHREAD_STACK_SIZE;

    thread->next = current_thread->next;
    current_thread->next = thread;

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

    while (candidate != prev && candidate->state == KTHREAD_DEAD) {
        candidate = candidate->next;
    }

    if (candidate == prev || candidate->state != KTHREAD_READY) {
        return;
    }

    if (prev->state == KTHREAD_RUNNING) {
        prev->state = KTHREAD_READY;
    }
    candidate->state = KTHREAD_RUNNING;
    current_thread = candidate;
    switch_count++;

    kthread_context_switch(&prev->rsp, candidate->rsp);
}

void sched_yield(void)
{
    uint64_t flags = irq_save_disable();
    schedule_locked();
    irq_restore(flags);
}

void sched_on_tick(void)
{
    if (!sched_active) {
        return;
    }
    schedule_locked();
}

void kthread_join(kthread_t *thread)
{
    if (!sched_active || thread == NULL || thread == current_thread) {
        return;
    }

    while (thread->state != KTHREAD_DEAD) {
        sched_yield();
    }

    uint64_t flags = irq_save_disable();
    kthread_t *prev = current_thread;
    kthread_t *curr = prev->next;
    bool found = false;

    while (curr != current_thread) {
        if (curr == thread) {
            prev->next = curr->next;
            found = true;
            break;
        }
        prev = curr;
        curr = curr->next;
    }
    irq_restore(flags);

    if (found) {
        kfree(thread->stack_base);
        kfree(thread);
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
        if (curr->state == KTHREAD_DEAD) {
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
