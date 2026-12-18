#ifndef STREAMGUARD_CHUNK_H
#define STREAMGUARD_CHUNK_H

#include <stddef.h>
#include <stdint.h>

/*
 * Callback invoked for each slice of an input stream.
 * Returns 0 to continue, non-zero to stop early.
 */
typedef int (*sg_chunk_fn)(void *ctx, const uint8_t *chunk, size_t len, int is_final);

typedef enum {
    SG_SCHED_ONESHOT = 0,
    SG_SCHED_1BYTE = 1,
    SG_SCHED_2BYTE = 2,
    SG_SCHED_3BYTE = 3,
    SG_SCHED_DELIM = 4,
    SG_SCHED_ABORT_HALF = 5,
} sg_schedule_t;

static inline int sg_is_delim(uint8_t b) {
    return b == '\n' || b == '\r' || b == '>' || b == '<' || b == ';';
}

/*
 * Feeds [data, data + size) to `fn` according to `sched`.
 * - SG_SCHED_ABORT_HALF stops after feeding half the stream without is_final=1,
 *   exercising mid-stream cleanup paths under LeakSanitizer.
 */
static inline int sg_feed_schedule(
    sg_schedule_t sched,
    const uint8_t *data,
    size_t size,
    sg_chunk_fn fn,
    void *ctx
) {
    if (size == 0) {
        return fn(ctx, data, 0, sched == SG_SCHED_ABORT_HALF ? 0 : 1);
    }
    if (sched == SG_SCHED_ONESHOT) {
        return fn(ctx, data, size, 1);
    }
    if (sched == SG_SCHED_ABORT_HALF) {
        size_t half = size / 2;
        if (half == 0) half = 1;
        return fn(ctx, data, half, 0);
    }
    if (sched == SG_SCHED_DELIM) {
        size_t start = 0;
        for (size_t i = 0; i < size; i++) {
            if (sg_is_delim(data[i]) || i + 1 == size) {
                size_t n = i - start + 1;
                int is_final = (i + 1 == size) ? 1 : 0;
                int rc = fn(ctx, data + start, n, is_final);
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
        int rc = fn(ctx, data + off, n, is_final);
        if (rc != 0) return rc;
        off += n;
    }
    return 0;
}

#endif
