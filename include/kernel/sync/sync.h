#ifndef MIN_KERNEL_SYNC_SYNC_H
#define MIN_KERNEL_SYNC_SYNC_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    volatile uint32_t locked;
    uint64_t saved_rflags;
} spinlock_t;

typedef struct {
    spinlock_t guard;
    volatile bool locked;
    volatile uint64_t owner_tid;
} mutex_t;

void spinlock_init(spinlock_t *lock);
void spinlock_acquire(spinlock_t *lock);
void spinlock_release(spinlock_t *lock);

void mutex_init(mutex_t *mtx);
void mutex_lock(mutex_t *mtx);
void mutex_unlock(mutex_t *mtx);

#endif
