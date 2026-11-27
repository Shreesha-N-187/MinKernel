#include <kernel/mm/pmm.h>
#include <stddef.h>

static uint8_t *pmm_bitmap = NULL;
static uint64_t total_frames = 0;
static uint64_t free_frames = 0;
static uint64_t last_alloc_hint = 1;

static inline uint64_t align_up(uint64_t val, uint64_t align)
{
    return (val + align - 1ULL) & ~(align - 1ULL);
}

static inline uint64_t align_down(uint64_t val, uint64_t align)
{
    return val & ~(align - 1ULL);
}

static inline void bitmap_set(uint64_t frame)
{
    pmm_bitmap[frame >> 3] |= (uint8_t)(1U << (frame & 7U));
}

static inline void bitmap_clear(uint64_t frame)
{
    pmm_bitmap[frame >> 3] &= (uint8_t)~(1U << (frame & 7U));
}

static inline bool bitmap_test(uint64_t frame)
{
    return (pmm_bitmap[frame >> 3] & (uint8_t)(1U << (frame & 7U))) != 0;
}

static void mark_region_free(uintptr_t base, uint64_t length)
{
    uintptr_t start = (uintptr_t)align_up(base, PAGE_SIZE);
    uintptr_t end = (uintptr_t)align_down(base + length, PAGE_SIZE);
    if (end <= start) {
        return;
    }

    uint64_t first_frame = start / PAGE_SIZE;
    uint64_t last_frame = end / PAGE_SIZE;
    if (last_frame > total_frames) {
        last_frame = total_frames;
    }

    for (uint64_t f = first_frame; f < last_frame; ++f) {
        if (f == 0) {
            continue;
        }
        if (bitmap_test(f)) {
            bitmap_clear(f);
            free_frames++;
        }
    }
}

static void mark_region_used(uintptr_t base, uint64_t length)
{
    uintptr_t start = (uintptr_t)align_down(base, PAGE_SIZE);
    uintptr_t end = (uintptr_t)align_up(base + length, PAGE_SIZE);
    if (end <= start) {
        return;
    }

    uint64_t first_frame = start / PAGE_SIZE;
    uint64_t last_frame = end / PAGE_SIZE;
    if (last_frame > total_frames) {
        last_frame = total_frames;
    }

    for (uint64_t f = first_frame; f < last_frame; ++f) {
        if (!bitmap_test(f)) {
            bitmap_set(f);
            if (free_frames > 0) {
                free_frames--;
            }
        }
    }
}

bool pmm_init(const struct limine_memmap_response *mmap, uint64_t hhdm_offset)
{
    if (mmap == NULL || mmap->entries == NULL || mmap->entry_count == 0) {
        return false;
    }

    uint64_t highest_usable = 0;
    for (uint64_t i = 0; i < mmap->entry_count; ++i) {
        const struct limine_memmap_entry *entry = mmap->entries[i];
        if (entry->type == LIMINE_MEMMAP_USABLE) {
            uint64_t top = align_down(entry->base + entry->length, PAGE_SIZE);
            if (top > highest_usable) {
                highest_usable = top;
            }
        }
    }

    if (highest_usable <= PAGE_SIZE) {
        return false;
    }

    total_frames = highest_usable / PAGE_SIZE;
    uint64_t bitmap_bytes = align_up((total_frames + 7ULL) / 8ULL, PAGE_SIZE);

    uintptr_t bitmap_phys = 0;
    for (uint64_t i = 0; i < mmap->entry_count; ++i) {
        const struct limine_memmap_entry *entry = mmap->entries[i];
        if (entry->type != LIMINE_MEMMAP_USABLE) {
            continue;
        }
        uintptr_t start = (uintptr_t)align_up(entry->base, PAGE_SIZE);
        if (start == 0) {
            start = PAGE_SIZE;
        }
        uintptr_t end = (uintptr_t)align_down(entry->base + entry->length, PAGE_SIZE);
        if (end > start && (end - start) >= bitmap_bytes) {
            bitmap_phys = start;
            break;
        }
    }

    if (bitmap_phys == 0) {
        return false;
    }

    pmm_bitmap = (uint8_t *)(bitmap_phys + hhdm_offset);
    for (uint64_t i = 0; i < bitmap_bytes; ++i) {
        pmm_bitmap[i] = 0xFF;
    }

    free_frames = 0;
    for (uint64_t i = 0; i < mmap->entry_count; ++i) {
        const struct limine_memmap_entry *entry = mmap->entries[i];
        if (entry->type == LIMINE_MEMMAP_USABLE) {
            mark_region_free((uintptr_t)entry->base, entry->length);
        }
    }

    /* Protect physical frame 0 and the PMM bitmap storage itself */
    mark_region_used(0, PAGE_SIZE);
    mark_region_used(bitmap_phys, bitmap_bytes);
    last_alloc_hint = 1;

    return free_frames > 0;
}

uintptr_t pmm_alloc_frame(void)
{
    if (pmm_bitmap == NULL || free_frames == 0) {
        return 0;
    }

    for (uint64_t pass = 0; pass < 2; ++pass) {
        uint64_t start = (pass == 0) ? last_alloc_hint : 1;
        uint64_t end = (pass == 0) ? total_frames : last_alloc_hint;

        for (uint64_t f = start; f < end; ++f) {
            if (!bitmap_test(f)) {
                bitmap_set(f);
                free_frames--;
                last_alloc_hint = f + 1;
                return (uintptr_t)(f * PAGE_SIZE);
            }
        }
    }

    return 0;
}

void pmm_free_frame(uintptr_t phys_addr)
{
    if (pmm_bitmap == NULL || phys_addr == 0 || (phys_addr & (PAGE_SIZE - 1ULL)) != 0) {
        return;
    }

    uint64_t frame = phys_addr / PAGE_SIZE;
    if (frame >= total_frames) {
        return;
    }

    if (bitmap_test(frame)) {
        bitmap_clear(frame);
        free_frames++;
        if (frame < last_alloc_hint) {
            last_alloc_hint = frame;
        }
    }
}

uint64_t pmm_total_frame_count(void)
{
    return total_frames;
}

uint64_t pmm_free_frame_count(void)
{
    return free_frames;
}
