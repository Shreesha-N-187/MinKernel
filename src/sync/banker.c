#include <kernel/sync/banker.h>

bool banker_init(banker_state_t *st, size_t num_procs, size_t num_res,
                 const uint32_t *available)
{
    if (st == NULL || available == NULL ||
        num_procs == 0 || num_procs > BANKER_MAX_PROCS ||
        num_res == 0 || num_res > BANKER_MAX_RES) {
        return false;
    }

    st->num_procs = num_procs;
    st->num_res = num_res;

    for (size_t r = 0; r < BANKER_MAX_RES; ++r) {
        st->available[r] = (r < num_res) ? available[r] : 0;
    }
    for (size_t p = 0; p < BANKER_MAX_PROCS; ++p) {
        for (size_t r = 0; r < BANKER_MAX_RES; ++r) {
            st->max[p][r] = 0;
            st->allocation[p][r] = 0;
            st->need[p][r] = 0;
        }
    }
    return true;
}

bool banker_set_process(banker_state_t *st, size_t pid,
                        const uint32_t *max_claim, const uint32_t *alloc)
{
    if (st == NULL || max_claim == NULL || alloc == NULL || pid >= st->num_procs) {
        return false;
    }
    for (size_t r = 0; r < st->num_res; ++r) {
        if (alloc[r] > max_claim[r]) {
            return false;
        }
        st->max[pid][r] = max_claim[r];
        st->allocation[pid][r] = alloc[r];
        st->need[pid][r] = max_claim[r] - alloc[r];
    }
    return true;
}

bool banker_is_safe(const banker_state_t *st, size_t *safe_seq_out)
{
    if (st == NULL) {
        return false;
    }

    uint32_t work[BANKER_MAX_RES];
    bool finish[BANKER_MAX_PROCS];

    for (size_t r = 0; r < st->num_res; ++r) {
        work[r] = st->available[r];
    }
    for (size_t p = 0; p < st->num_procs; ++p) {
        finish[p] = false;
    }

    size_t count = 0;
    while (count < st->num_procs) {
        bool progressed = false;
        for (size_t p = 0; p < st->num_procs; ++p) {
            if (finish[p]) {
                continue;
            }
            bool can_run = true;
            for (size_t r = 0; r < st->num_res; ++r) {
                if (st->need[p][r] > work[r]) {
                    can_run = false;
                    break;
                }
            }
            if (can_run) {
                for (size_t r = 0; r < st->num_res; ++r) {
                    work[r] += st->allocation[p][r];
                }
                finish[p] = true;
                if (safe_seq_out != NULL) {
                    safe_seq_out[count] = p;
                }
                count++;
                progressed = true;
            }
        }
        if (!progressed) {
            return false;
        }
    }
    return true;
}

bool banker_request(banker_state_t *st, size_t pid, const uint32_t *req)
{
    if (st == NULL || req == NULL || pid >= st->num_procs) {
        return false;
    }

    /* 1. Validate request <= need and request <= available */
    for (size_t r = 0; r < st->num_res; ++r) {
        if (req[r] > st->need[pid][r] || req[r] > st->available[r]) {
            return false;
        }
    }

    /* 2. Speculatively allocate */
    for (size_t r = 0; r < st->num_res; ++r) {
        st->available[r] -= req[r];
        st->allocation[pid][r] += req[r];
        st->need[pid][r] -= req[r];
    }

    /* 3. Roll back if unsafe */
    if (!banker_is_safe(st, NULL)) {
        for (size_t r = 0; r < st->num_res; ++r) {
            st->available[r] += req[r];
            st->allocation[pid][r] -= req[r];
            st->need[pid][r] += req[r];
        }
        return false;
    }
    return true;
}

void banker_release(banker_state_t *st, size_t pid, const uint32_t *rel)
{
    if (st == NULL || rel == NULL || pid >= st->num_procs) {
        return;
    }
    for (size_t r = 0; r < st->num_res; ++r) {
        uint32_t amt = (rel[r] > st->allocation[pid][r]) ? st->allocation[pid][r] : rel[r];
        st->allocation[pid][r] -= amt;
        st->available[r] += amt;
        st->need[pid][r] += amt;
    }
}

size_t banker_detect_deadlock(const banker_state_t *st,
                              const uint32_t req_matrix[BANKER_MAX_PROCS][BANKER_MAX_RES],
                              bool deadlocked_out[BANKER_MAX_PROCS])
{
    if (st == NULL || req_matrix == NULL) {
        return 0;
    }

    uint32_t work[BANKER_MAX_RES];
    bool finish[BANKER_MAX_PROCS];

    for (size_t r = 0; r < st->num_res; ++r) {
        work[r] = st->available[r];
    }
    for (size_t p = 0; p < st->num_procs; ++p) {
        bool has_alloc = false;
        for (size_t r = 0; r < st->num_res; ++r) {
            if (st->allocation[p][r] > 0) {
                has_alloc = true;
                break;
            }
        }
        finish[p] = !has_alloc;
    }

    bool progressed = true;
    while (progressed) {
        progressed = false;
        for (size_t p = 0; p < st->num_procs; ++p) {
            if (finish[p]) {
                continue;
            }
            bool can_finish = true;
            for (size_t r = 0; r < st->num_res; ++r) {
                if (req_matrix[p][r] > work[r]) {
                    can_finish = false;
                    break;
                }
            }
            if (can_finish) {
                for (size_t r = 0; r < st->num_res; ++r) {
                    work[r] += st->allocation[p][r];
                }
                finish[p] = true;
                progressed = true;
            }
        }
    }

    size_t dead_count = 0;
    for (size_t p = 0; p < st->num_procs; ++p) {
        bool dead = !finish[p];
        if (deadlocked_out != NULL) {
            deadlocked_out[p] = dead;
        }
        if (dead) {
            dead_count++;
        }
    }
    return dead_count;
}
