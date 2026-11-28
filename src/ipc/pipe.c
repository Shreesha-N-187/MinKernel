#include <kernel/ipc/pipe.h>
#include <kernel/mm/heap.h>
#include <kernel/sched/sched.h>

static inline uint64_t pipe_irq_save_disable(void)
{
    uint64_t flags = 0;
    __asm__ volatile ("pushfq; pop %0; cli" : "=r"(flags) :: "memory");
    return flags;
}

static inline void pipe_irq_restore(uint64_t flags)
{
    __asm__ volatile ("push %0; popfq" :: "r"(flags) : "memory", "cc");
}

pipe_t *pipe_create(void)
{
    pipe_t *p = (pipe_t *)kmalloc(sizeof(pipe_t));
    if (p == NULL) {
        return NULL;
    }
    p->head = 0;
    p->tail = 0;
    p->count = 0;
    p->readers = 1;
    p->writers = 1;
    return p;
}

void pipe_retain_read(pipe_t *p)
{
    if (p == NULL) return;
    uint64_t flags = pipe_irq_save_disable();
    p->readers++;
    pipe_irq_restore(flags);
}

void pipe_retain_write(pipe_t *p)
{
    if (p == NULL) return;
    uint64_t flags = pipe_irq_save_disable();
    p->writers++;
    pipe_irq_restore(flags);
}

void pipe_release_read(pipe_t *p)
{
    if (p == NULL) return;
    uint64_t flags = pipe_irq_save_disable();
    if (p->readers > 0) {
        p->readers--;
    }
    bool should_free = (p->readers == 0 && p->writers == 0);
    pipe_irq_restore(flags);
    if (should_free) {
        kfree(p);
    }
}

void pipe_release_write(pipe_t *p)
{
    if (p == NULL) return;
    uint64_t flags = pipe_irq_save_disable();
    if (p->writers > 0) {
        p->writers--;
    }
    bool should_free = (p->readers == 0 && p->writers == 0);
    pipe_irq_restore(flags);
    if (should_free) {
        kfree(p);
    }
}

int64_t pipe_read(pipe_t *p, void *dst, size_t len)
{
    if (p == NULL || dst == NULL) return -1;
    if (len == 0) return 0;

    uint8_t *out = (uint8_t *)dst;
    size_t total = 0;

    for (;;) {
        uint64_t flags = pipe_irq_save_disable();
        while (p->count > 0 && total < len) {
            out[total++] = p->buf[p->head];
            p->head = (p->head + 1) % PIPE_BUF_SIZE;
            p->count--;
        }
        bool done = (total > 0) || (p->writers == 0);
        pipe_irq_restore(flags);

        if (done) {
            return (int64_t)total;
        }
        sched_yield();
    }
}

int64_t pipe_write(pipe_t *p, const void *src, size_t len)
{
    if (p == NULL || src == NULL) return -1;
    if (len == 0) return 0;

    const uint8_t *in = (const uint8_t *)src;
    size_t total = 0;

    while (total < len) {
        uint64_t flags = pipe_irq_save_disable();
        if (p->readers == 0) {
            pipe_irq_restore(flags);
            return (total > 0) ? (int64_t)total : -1;
        }
        while (p->count < PIPE_BUF_SIZE && total < len) {
            p->buf[p->tail] = in[total++];
            p->tail = (p->tail + 1) % PIPE_BUF_SIZE;
            p->count++;
        }
        bool full = (total < len && p->count == PIPE_BUF_SIZE);
        pipe_irq_restore(flags);

        if (full) {
            sched_yield();
        }
    }

    return (int64_t)total;
}
