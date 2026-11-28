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
    uint64_t reserved;
} HeapBlockHeader;

_Static_assert(sizeof(HeapBlockHeader) % HEAP_ALIGN == 0,
               "HeapBlockHeader must preserve 16-byte payload alignment");

static HeapBlockHeader *heap_head = NULL;
static uintptr_t heap_break = 0;
static size_t total_mapped = 0;
static size_t initial_mapped = 0;

static inline uint64_t heap_irq_save(void)
{
    uint64_t rflags = 0;
    __asm__ volatile ("pushfq; pop %0; cli" : "=r"(rflags) : : "memory");
    return rflags;
}

static inline void heap_irq_restore(uint64_t rflags)
{
    if ((rflags & (1ULL << 9)) != 0) {
        __asm__ volatile ("sti" : : : "memory");
    }
}

static inline size_t align_up_size(size_t val, size_t align)
{
    return (val + align - 1ULL) & ~(align - 1ULL);
}

static bool heap_expand_locked(size_t min_bytes)
{
    uintptr_t pml4 = vmm_kernel_pml4();
    if (pml4 == 0) {
        return false;
    }

    if (min_bytes > ((size_t)-1) - sizeof(HeapBlockHeader) - PAGE_SIZE) {
        return false;
    }

    size_t needed = align_up_size(min_bytes + sizeof(HeapBlockHeader), PAGE_SIZE);
    size_t pages = needed / PAGE_SIZE;

    uintptr_t region_start = heap_break;
    size_t mapped_pages = 0;

    for (size_t i = 0; i < pages; ++i) {
        uintptr_t phys = pmm_alloc_frame();
        if (phys == 0) {
            goto rollback;
        }
        uintptr_t va = region_start + (i * PAGE_SIZE);
        if (!vmm_map_page(pml4, va, phys, VMM_PRESENT | VMM_WRITABLE | VMM_NO_EXECUTE)) {
            pmm_free_frame(phys);
            goto rollback;
        }
        mapped_pages++;
    }

    heap_break += pages * PAGE_SIZE;
    total_mapped += pages * PAGE_SIZE;

    HeapBlockHeader *new_block = (HeapBlockHeader *)region_start;
    new_block->magic = HEAP_MAGIC;
    new_block->size = (pages * PAGE_SIZE) - sizeof(HeapBlockHeader);
    new_block->is_free = true;
    new_block->prev = NULL;
    new_block->next = NULL;
    new_block->reserved = 0;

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

rollback:
    for (size_t i = 0; i < mapped_pages; ++i) {
        uintptr_t va = region_start + (i * PAGE_SIZE);
        uintptr_t phys = vmm_unmap_page(pml4, va);
        if (phys != 0) {
            pmm_free_frame(phys);
        }
    }
    return false;
}

bool heap_init(size_t initial_pages)
{
    if (initial_pages == 0) {
        initial_pages = 4;
    }

    uint64_t flags = heap_irq_save();
    heap_head = NULL;
    heap_break = KERNEL_HEAP_START;
    total_mapped = 0;
    initial_mapped = 0;
    bool ok = heap_expand_locked((initial_pages * PAGE_SIZE) - sizeof(HeapBlockHeader));
    if (ok) {
        initial_mapped = total_mapped;
    }
    heap_irq_restore(flags);
    return ok;
}

void *kmalloc(size_t size)
{
    if (size == 0 ||
        size > ((size_t)-1) - sizeof(HeapBlockHeader) - PAGE_SIZE - HEAP_ALIGN) {
        return NULL;
    }

    size_t aligned_size = align_up_size(size, HEAP_ALIGN);
    uint64_t flags = heap_irq_save();

    if (heap_head == NULL) {
        heap_irq_restore(flags);
        return NULL;
    }

    for (int attempt = 0; attempt < 2; ++attempt) {
        HeapBlockHeader *curr = heap_head;
        while (curr != NULL) {
            if (curr->magic != HEAP_MAGIC) {
                heap_irq_restore(flags);
                return NULL;
            }
            if (curr->is_free && curr->size >= aligned_size) {
                size_t remaining = curr->size - aligned_size;
                if (remaining >= sizeof(HeapBlockHeader) + HEAP_ALIGN) {
                    HeapBlockHeader *split =
                        (HeapBlockHeader *)((uintptr_t)(curr + 1) + aligned_size);
                    split->magic = HEAP_MAGIC;
                    split->size = remaining - sizeof(HeapBlockHeader);
                    split->is_free = true;
                    split->prev = curr;
                    split->next = curr->next;
                    split->reserved = 0;

                    if (curr->next != NULL) {
                        curr->next->prev = split;
                    }
                    curr->next = split;
                    curr->size = aligned_size;
                }

                curr->is_free = false;
                void *result = (void *)(curr + 1);
                heap_irq_restore(flags);
                return result;
            }
            curr = curr->next;
        }

        if (!heap_expand_locked(aligned_size)) {
            heap_irq_restore(flags);
            return NULL;
        }
    }

    heap_irq_restore(flags);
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

    uint64_t flags = heap_irq_save();

    HeapBlockHeader *block = ((HeapBlockHeader *)ptr) - 1;
    if (block->magic != HEAP_MAGIC || block->is_free) {
        heap_irq_restore(flags);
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
        block = prev_block;
    }

    /* Reclaim whole trailing pages back to PMM if this is the tail block */
    if (block->next == NULL && block->is_free) {
        uintptr_t pml4 = vmm_kernel_pml4();
        uintptr_t min_keep_end = KERNEL_HEAP_START + initial_mapped;
        uintptr_t min_block_end = (uintptr_t)align_up_size(
            (size_t)((uintptr_t)block + sizeof(HeapBlockHeader) + HEAP_ALIGN),
            PAGE_SIZE
        );
        uintptr_t new_break = (min_block_end > min_keep_end) ? min_block_end : min_keep_end;

        if (pml4 != 0 && heap_break > new_break) {
            size_t reclaim_bytes = (size_t)(heap_break - new_break);
            size_t reclaim_pages = reclaim_bytes / PAGE_SIZE;
            for (size_t i = 0; i < reclaim_pages; ++i) {
                uintptr_t va = new_break + (i * PAGE_SIZE);
                uintptr_t phys = vmm_unmap_page(pml4, va);
                if (phys != 0) {
                    pmm_free_frame(phys);
                }
            }
            heap_break = new_break;
            total_mapped -= reclaim_bytes;
            block->size -= reclaim_bytes;
        }
    }

    heap_irq_restore(flags);
}

size_t heap_mapped_bytes(void)
{
    uint64_t flags = heap_irq_save();
    size_t mapped = total_mapped;
    heap_irq_restore(flags);
    return mapped;
}

size_t heap_free_bytes(void)
{
    uint64_t flags = heap_irq_save();
    size_t free_total = 0;
    HeapBlockHeader *curr = heap_head;
    while (curr != NULL && curr->magic == HEAP_MAGIC) {
        if (curr->is_free) {
            free_total += curr->size;
        }
        curr = curr->next;
    }
    heap_irq_restore(flags);
    return free_total;
}
