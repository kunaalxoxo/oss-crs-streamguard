#ifndef STREAMGUARD_CHUNK_H
#define STREAMGUARD_CHUNK_H

#include <stddef.h>
#include <stdint.h>

/*
 * Callback invoked for each slice of an input stream.
 * Returns 0 to continue, non-zero to stop early (expected error or suspend abort).
 * Callers must not assume `chunk` remains valid after `sg_chunk_fn` returns.
 */
typedef int (*sg_chunk_fn)(void *ctx, const uint8_t *chunk, size_t len, int is_final);

/* Optional reset hook called between incremental parser reuse cycles. */
typedef int (*sg_reset_fn)(void *ctx);

typedef enum {
    SG_SCHED_ONESHOT = 0,
    SG_SCHED_1BYTE = 1,
    SG_SCHED_2BYTE = 2,
    SG_SCHED_3BYTE = 3,
    SG_SCHED_DELIM = 4,
    SG_SCHED_ABORT_HALF = 5,
    SG_SCHED_ZERO_LEN = 6,
} sg_schedule_t;

static inline int sg_is_delim(uint8_t b) {
    return b == '\n' || b == '\r' || b == '>' || b == '<' || b == ';';
}

static inline const uint8_t *sg_safe_slice(const uint8_t *data, size_t off) {
    static const uint8_t empty_sentinel = 0;
    return data ? (data + off) : &empty_sentinel;
}

/*
 * Feeds [data, data + size) using sorted split offsets in `offsets[0..n_offsets-1]`.
 * Duplicate or out-of-range offsets are ignored; inserts zero-length probes if
 * `allow_zero` is non-zero.
 */
static inline int sg_feed_boundaries(
    const uint8_t *data,
    size_t size,
    const size_t *offsets,
    size_t n_offsets,
    int allow_zero,
    sg_chunk_fn fn,
    void *ctx
) {
    if (size == 0) {
        return fn(ctx, sg_safe_slice(data, 0), 0, 1);
    }
    size_t pos = 0;
    for (size_t i = 0; i < n_offsets && pos < size; i++) {
        size_t cut = offsets[i];
        if (cut > size) cut = size;
        if (cut == pos) {
            if (allow_zero) {
                int rc = fn(ctx, sg_safe_slice(data, pos), 0, 0);
                if (rc != 0) return rc;
            }
            continue;
        }
        if (cut < pos) continue;
        size_t n = cut - pos;
        int is_final = (cut == size) ? 1 : 0;
        int rc = fn(ctx, sg_safe_slice(data, pos), n, is_final);
        if (rc != 0) return rc;
        pos = cut;
    }
    if (pos < size) {
        return fn(ctx, sg_safe_slice(data, pos), size - pos, 1);
    }
    return 0;
}

/*
 * Feeds [data, data + size) to `fn` according to `sched`.
 * - SG_SCHED_ABORT_HALF stops after feeding half the stream without is_final=1,
 *   exercising mid-stream cleanup paths under LeakSanitizer.
 * - SG_SCHED_ZERO_LEN injects zero-length non-final chunks around fragments and
 *   terminates cleanly even when size == 0.
 */
static inline int sg_feed_schedule(
    sg_schedule_t sched,
    const uint8_t *data,
    size_t size,
    sg_chunk_fn fn,
    void *ctx
) {
    if (size == 0) {
        if (sched == SG_SCHED_ZERO_LEN) {
            int rc = fn(ctx, sg_safe_slice(data, 0), 0, 0);
            if (rc != 0) return rc;
        }
        return fn(ctx, sg_safe_slice(data, 0), 0, sched == SG_SCHED_ABORT_HALF ? 0 : 1);
    }
    if (sched == SG_SCHED_ONESHOT) {
        return fn(ctx, sg_safe_slice(data, 0), size, 1);
    }
    if (sched == SG_SCHED_ABORT_HALF) {
        size_t half = size / 2;
        if (half == 0) half = 1;
        return fn(ctx, sg_safe_slice(data, 0), half, 0);
    }
    if (sched == SG_SCHED_ZERO_LEN) {
        size_t half = size / 2;
        int rc = fn(ctx, sg_safe_slice(data, 0), 0, 0);
        if (rc != 0) return rc;
        if (half > 0) {
            rc = fn(ctx, sg_safe_slice(data, 0), half, 0);
            if (rc != 0) return rc;
            rc = fn(ctx, sg_safe_slice(data, half), 0, 0);
            if (rc != 0) return rc;
        }
        return fn(ctx, sg_safe_slice(data, half), size - half, 1);
    }
    if (sched == SG_SCHED_DELIM) {
        size_t start = 0;
        for (size_t i = 0; i < size; i++) {
            if (sg_is_delim(data[i]) || i + 1 == size) {
                size_t n = i - start + 1;
                int is_final = (i + 1 == size) ? 1 : 0;
                int rc = fn(ctx, sg_safe_slice(data, start), n, is_final);
                if (rc != 0) return rc;
                start = i + 1;
            }
        }
        return 0;
    }

    size_t stride = (sched == SG_SCHED_1BYTE) ? 1 : (sched == SG_SCHED_2BYTE ? 2 : 3);
    size_t off = 0;
    while (off < size) {
        size_t n = (size - off < stride) ? (size - off) : stride;
        int is_final = (off + n == size) ? 1 : 0;
        int rc = fn(ctx, sg_safe_slice(data, off), n, is_final);
        if (rc != 0) return rc;
        off += n;
    }
    return 0;
}

/*
 * Exercises parser reuse across an interrupted stream and reset boundary:
 * feeds `first_buf` with SG_SCHED_ABORT_HALF, calls `reset_fn(ctx)`, then feeds
 * `second_buf` to completion with SG_SCHED_3BYTE.
 */
static inline int sg_run_reset_cycle(
    const uint8_t *first_buf,
    size_t first_len,
    const uint8_t *second_buf,
    size_t second_len,
    sg_chunk_fn fn,
    sg_reset_fn reset_fn,
    void *ctx
) {
    (void)sg_feed_schedule(SG_SCHED_ABORT_HALF, first_buf, first_len, fn, ctx);
    if (reset_fn) {
        int rrc = reset_fn(ctx);
        if (rrc != 0) return rrc;
    }
    return sg_feed_schedule(SG_SCHED_3BYTE, second_buf, second_len, fn, ctx);
}

#endif
