#ifndef MIN_USER_SYSCALL_H
#define MIN_USER_SYSCALL_H

#include <stddef.h>
#include <stdint.h>

#define SYS_WRITE   1ULL
#define SYS_GETTID  2ULL
#define SYS_YIELD   3ULL
#define SYS_EXIT    4ULL
#define SYS_SYSINFO 5ULL

typedef struct {
    uint64_t ticks;
    uint64_t free_frames;
    uint64_t total_frames;
    uint64_t ctx_switches;
} sysinfo_t;

static inline int64_t sys_write(int fd, const void *buf, size_t len)
{
    int64_t ret;
    __asm__ volatile (
        "syscall"
        : "=a"(ret)
        : "a"(SYS_WRITE), "D"((uint64_t)fd), "S"(buf), "d"(len)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline uint64_t sys_gettid(void)
{
    uint64_t ret;
    __asm__ volatile (
        "syscall"
        : "=a"(ret)
        : "a"(SYS_GETTID)
        : "rcx", "r11", "memory"
    );
    return ret;
}

static inline void sys_yield(void)
{
    __asm__ volatile (
        "syscall"
        :
        : "a"(SYS_YIELD)
        : "rcx", "r11", "memory"
    );
}

static inline int64_t sys_sysinfo(sysinfo_t *info)
{
    int64_t ret;
    __asm__ volatile (
        "syscall"
        : "=a"(ret)
        : "a"(SYS_SYSINFO), "D"(info)
        : "rcx", "r11", "memory"
    );
    return ret;
}

__attribute__((noreturn))
static inline void sys_exit(uint64_t status)
{
    __asm__ volatile (
        "syscall"
        :
        : "a"(SYS_EXIT), "D"(status)
        : "rcx", "r11", "memory"
    );
    for (;;) {}
}

#endif
