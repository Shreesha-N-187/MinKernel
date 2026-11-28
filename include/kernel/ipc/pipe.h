#ifndef MIN_KERNEL_IPC_PIPE_H
#define MIN_KERNEL_IPC_PIPE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PIPE_BUF_SIZE 4096ULL

typedef struct pipe {
    uint8_t buf[PIPE_BUF_SIZE];
    size_t head;
    size_t tail;
    size_t count;
    size_t readers;
    size_t writers;
} pipe_t;

pipe_t *pipe_create(void);
void pipe_retain_read(pipe_t *p);
void pipe_retain_write(pipe_t *p);
void pipe_release_read(pipe_t *p);
void pipe_release_write(pipe_t *p);
int64_t pipe_read(pipe_t *p, void *dst, size_t len);
int64_t pipe_write(pipe_t *p, const void *src, size_t len);

#endif
