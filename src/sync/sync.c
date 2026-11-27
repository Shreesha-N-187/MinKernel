#include <kernel/sched/sched.h>
#include <kernel/sync/sync.h>
#include <stddef.h>

static inline uint64_t read_rflags_and_cli(void)
{
    uint64_t rflags;
    __asm__ volatile ("pushfq; pop %0; cli" : "=r"(rflags) : : "memory");
    return rflags;
}

static inline void restore_rflags(uint64_t rflags)
{
    if ((rflags & (1ULL << 9)) != 0) {
        __asm__ volatile ("sti" : : : "memory");
    }
}

void spinlock_init(spinlock_t *lock)
{
    if (lock != NULL) {
        lock->locked = 0U;
        lock->saved_rflags = 0ULL;
    }
}

void spinlock_acquire(spinlock_t *lock)
{
    if (lock == NULL) {
        return;
    }

    uint64_t flags = read_rflags_and_cli();
    while (__atomic_exchange_n(&lock->locked, 1U, __ATOMIC_ACQUIRE) != 0U) {
        __asm__ volatile ("pause");
    }
    lock->saved_rflags = flags;
}

void spinlock_release(spinlock_t *lock)
{
    if (lock == NULL) {
        return;
    }

    uint64_t flags = lock->saved_rflags;
    __atomic_store_n(&lock->locked, 0U, __ATOMIC_RELEASE);
    restore_rflags(flags);
}

void mutex_init(mutex_t *mtx)
{
    if (mtx != NULL) {
        spinlock_init(&mtx->guard);
        mtx->locked = false;
        mtx->owner_tid = 0;
    }
}

void mutex_lock(mutex_t *mtx)
{
    if (mtx == NULL) {
        return;
    }

    for (;;) {
        spinlock_acquire(&mtx->guard);
        if (!mtx->locked) {
            mtx->locked = true;
            mtx->owner_tid = sched_current_tid();
            spinlock_release(&mtx->guard);
            return;
        }
        spinlock_release(&mtx->guard);
        sched_yield();
    }
}

void mutex_unlock(mutex_t *mtx)
{
    if (mtx == NULL) {
        return;
    }

    spinlock_acquire(&mtx->guard);
    if (mtx->locked && mtx->owner_tid == sched_current_tid()) {
        mtx->locked = false;
        mtx->owner_tid = 0;
    }
    spinlock_release(&mtx->guard);
}

void sem_init(semaphore_t *sem, int32_t initial_count)
{
    if (sem != NULL) {
        spinlock_init(&sem->guard);
        sem->count = (initial_count >= 0) ? initial_count : 0;
    }
}

void sem_wait(semaphore_t *sem)
{
    if (sem == NULL) {
        return;
    }

    for (;;) {
        spinlock_acquire(&sem->guard);
        if (sem->count > 0) {
            sem->count--;
            spinlock_release(&sem->guard);
            return;
        }
        spinlock_release(&sem->guard);
        sched_yield();
    }
}

void sem_post(semaphore_t *sem)
{
    if (sem == NULL) {
        return;
    }

    spinlock_acquire(&sem->guard);
    sem->count++;
    spinlock_release(&sem->guard);
}
