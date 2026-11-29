#ifndef MIN_KERNEL_SYNC_BANKER_H
#define MIN_KERNEL_SYNC_BANKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BANKER_MAX_PROCS 16
#define BANKER_MAX_RES   8

typedef struct {
    size_t num_procs;
    size_t num_res;
    uint32_t available[BANKER_MAX_RES];
    uint32_t max[BANKER_MAX_PROCS][BANKER_MAX_RES];
    uint32_t allocation[BANKER_MAX_PROCS][BANKER_MAX_RES];
    uint32_t need[BANKER_MAX_PROCS][BANKER_MAX_RES];
} banker_state_t;

bool banker_init(banker_state_t *st, size_t num_procs, size_t num_res,
                 const uint32_t *available);
bool banker_set_process(banker_state_t *st, size_t pid,
                        const uint32_t *max_claim, const uint32_t *alloc);
bool banker_is_safe(const banker_state_t *st, size_t *safe_seq_out);
bool banker_request(banker_state_t *st, size_t pid, const uint32_t *req);
void banker_release(banker_state_t *st, size_t pid, const uint32_t *rel);
size_t banker_detect_deadlock(const banker_state_t *st,
                              const uint32_t req_matrix[BANKER_MAX_PROCS][BANKER_MAX_RES],
                              bool deadlocked_out[BANKER_MAX_PROCS]);

#endif
