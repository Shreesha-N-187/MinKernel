#include <kernel/mm/heap.h>
#include <kernel/mm/pmm.h>
#include <kernel/mm/vmm.h>

#define HEAP_MAGIC 0x4D4B4850ULL /* "MKHP" */
#define HEAP_ALIGN 16ULL

typedef struct HeapBlockHeader {
    uint64_t magic;
    size_t size; /* Payload size in bytes (excluding header) */
    bool is_free;
    struct HeapBlockHeader *prev;
    struct HeapBlockHeader *next;
} HeapBlockHeader;

static HeapBlockHeader *heap_head = NULL;
static uintptr_t heap_break = 0;
static size_t total_mapped = 0;

static inline size_t align_up_size(size_t val, size_t align)
{
    return (val + align - 1ULL) & ~(align - 1ULL);
}

static bool heap_expand(size_t min_bytes)
{
    uintptr_t pml4 = vmm_kernel_pml4();
    if (pml4 == 0) {
        return false;
    }

    size_t needed = align_up_size(min_bytes + sizeof(HeapBlockHeader), PAGE_SIZE);
    size_t pages = needed / PAGE_SIZE;

    uintptr_t region_start = heap_break;
    for (size_t i = 0; i < pages; ++i) {
        uintptr_t phys = pmm_alloc_frame();
        if (phys == 0) {
            return false;
        }
        if (!vmm_map_page(pml4, heap_break, phys, VMM_PRESENT | VMM_WRITABLE | VMM_NO_EXECUTE)) {
            pmm_free_frame(phys);
            return false;
        }
        heap_break += PAGE_SIZE;
        total_mapped += PAGE_SIZE;
    }

    HeapBlockHeader *new_block = (HeapBlockHeader *)region_start;
    new_block->magic = HEAP_MAGIC;
    new_block->size = (pages * PAGE_SIZE) - sizeof(HeapBlockHeader);
    new_block->is_free = true;
    new_block->prev = NULL;
    new_block->next = NULL;

    if (heap_head == NULL) {
        heap_head = new_block;
        return true;
    }

    HeapBlockHeader *tail = heap_head;
    while (tail->next != NULL) {
        tail = tail->next;
    }

    if (tail->is_free) {
        tail->size += sizeof(HeapBlockHeader) + new_block->size;
    } else {
        tail->next = new_block;
        new_block->prev = tail;
    }

    return true;
}

bool heap_init(size_t initial_pages)
{
    if (initial_pages == 0) {
        initial_pages = 4;
    }

    heap_head = NULL;
    heap_break = KERNEL_HEAP_START;
    total_mapped = 0;

    return heap_expand((initial_pages * PAGE_SIZE) - sizeof(HeapBlockHeader));
}

void *kmalloc(size_t size)
{
    if (size == 0 || heap_head == NULL) {
        return NULL;
    }

    size_t aligned_size = align_up_size(size, HEAP_ALIGN);

    for (int attempt = 0; attempt < 2; ++attempt) {
        HeapBlockHeader *curr = heap_head;
        while (curr != NULL) {
            if (curr->magic != HEAP_MAGIC) {
                return NULL;
            }
            if (curr->is_free && curr->size >= aligned_size) {
                size_t remaining = curr->size - aligned_size;
                if (remaining >= sizeof(HeapBlockHeader) + HEAP_ALIGN) {
                    HeapBlockHeader *split = (HeapBlockHeader *)((uintptr_t)(curr + 1) + aligned_size);
                    split->magic = HEAP_MAGIC;
                    split->size = remaining - sizeof(HeapBlockHeader);
                    split->is_free = true;
                    split->prev = curr;
                    split->next = curr->next;

                    if (curr->next != NULL) {
                        curr->next->prev = split;
                    }
                    curr->next = split;
                    curr->size = aligned_size;
                }

                curr->is_free = false;
                return (void *)(curr + 1);
            }
            curr = curr->next;
        }

        if (!heap_expand(aligned_size)) {
            return NULL;
        }
    }

    return NULL;
}

void *kzalloc(size_t size)
{
    void *ptr = kmalloc(size);
    if (ptr != NULL) {
        uint8_t *bytes = (uint8_t *)ptr;
        for (size_t i = 0; i < size; ++i) {
            bytes[i] = 0;
        }
    }
    return ptr;
}

void kfree(void *ptr)
{
    if (ptr == NULL) {
        return;
    }

    HeapBlockHeader *block = ((HeapBlockHeader *)ptr) - 1;
    if (block->magic != HEAP_MAGIC || block->is_free) {
        return;
    }

    block->is_free = true;

    /* Coalesce with next block if free */
    if (block->next != NULL && block->next->magic == HEAP_MAGIC && block->next->is_free) {
        HeapBlockHeader *next_block = block->next;
        block->size += sizeof(HeapBlockHeader) + next_block->size;
        block->next = next_block->next;
        if (next_block->next != NULL) {
            next_block->next->prev = block;
        }
        next_block->magic = 0;
    }

    /* Coalesce with previous block if free */
    if (block->prev != NULL && block->prev->magic == HEAP_MAGIC && block->prev->is_free) {
        HeapBlockHeader *prev_block = block->prev;
        prev_block->size += sizeof(HeapBlockHeader) + block->size;
        prev_block->next = block->next;
        if (block->next != NULL) {
            block->next->prev = prev_block;
        }
        block->magic = 0;
    }
}

size_t heap_mapped_bytes(void)
{
    return total_mapped;
}

size_t heap_free_bytes(void)
{
    size_t free_total = 0;
    HeapBlockHeader *curr = heap_head;
    while (curr != NULL && curr->magic == HEAP_MAGIC) {
        if (curr->is_free) {
            free_total += curr->size;
        }
        curr = curr->next;
    }
    return free_total;
}
