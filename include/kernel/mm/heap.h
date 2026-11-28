#ifndef MIN_KERNEL_MM_HEAP_H
#define MIN_KERNEL_MM_HEAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KERNEL_HEAP_START 0xFFFFA00000000000ULL

bool heap_init(size_t initial_pages);
void *kmalloc(size_t size);
void *kzalloc(size_t size);
void kfree(void *ptr);

size_t heap_mapped_bytes(void);
size_t heap_free_bytes(void);

#endif
