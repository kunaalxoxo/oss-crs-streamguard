#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "hiredis.h"
#include "streamguard_chunk.h"

typedef struct {
    redisReader *reader;
    uint64_t digest;
    int reply_count;
    int proto_err;
} HiredisVerifyCtx;

static uint64_t fnv1a_step(uint64_t h, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void digest_reply(HiredisVerifyCtx *c, const redisReply *r) {
    if (!r) return;
    c->digest = fnv1a_step(c->digest, &r->type, sizeof(r->type));
    c->digest = fnv1a_step(c->digest, &r->integer, sizeof(r->integer));
    c->digest = fnv1a_step(c->digest, &r->len, sizeof(r->len));
    if (r->str && r->len > 0) {
        c->digest = fnv1a_step(c->digest, r->str, r->len);
    }
    c->digest = fnv1a_step(c->digest, &r->elements, sizeof(r->elements));
    for (size_t i = 0; i < r->elements; i++) {
        digest_reply(c, r->element[i]);
    }
}

static int feed_cb(void *vctx, const uint8_t *chunk, size_t len, int is_final) {
    (void)is_final;
    HiredisVerifyCtx *c = (HiredisVerifyCtx *)vctx;
    if (len > 0 && redisReaderFeed(c->reader, (const char *)chunk, len) != REDIS_OK) {
        c->proto_err = 1;
        return 1;
    }
    void *reply = NULL;
    int rc = REDIS_OK;
    while ((rc = redisReaderGetReply(c->reader, &reply)) == REDIS_OK && reply != NULL) {
        c->reply_count++;
        digest_reply(c, (const redisReply *)reply);
        freeReplyObject(reply);
        reply = NULL;
    }
    if (rc != REDIS_OK) {
        c->proto_err = 1;
        return 1;
    }
    return 0;
}

static int reset_cb(void *vctx) {
    HiredisVerifyCtx *c = (HiredisVerifyCtx *)vctx;
    redisReaderFree(c->reader);
    c->reader = redisReaderCreate();
    if (!c->reader) return 1;
    c->digest = 14695981039346656037ULL;
    c->reply_count = 0;
    c->proto_err = 0;
    return 0;
}

static int run_hiredis_sched(
    sg_schedule_t sched,
    const char *wire,
    size_t wlen,
    int unlimited_elements,
    HiredisVerifyCtx *out
) {
    memset(out, 0, sizeof(*out));
    out->digest = 14695981039346656037ULL;
    out->reader = redisReaderCreate();
    if (!out->reader) return -1;
    if (unlimited_elements) {
        out->reader->maxelements = 0;
    }
#ifdef SG_TEST_OVERREJECT_FRAGMENT
    if (sched != SG_SCHED_ONESHOT && sched != SG_SCHED_ABORT_HALF) {
        out->proto_err = 1;
        redisReaderFree(out->reader);
        out->reader = NULL;
        return -2;
    }
#endif
    int rc = sg_feed_schedule(sched, (const uint8_t *)wire, wlen, feed_cb, out);
    redisReaderFree(out->reader);
    out->reader = NULL;
    return rc;
}

static int read_file_bytes(const char *path, uint8_t **out_buf, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
    long sz = ftell(f);
    if (sz < 0) { fclose(f); return -1; }
    rewind(f);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return -1; }
    size_t nr = sz > 0 ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);
    buf[nr] = '\0';
    *out_buf = buf;
    *out_len = nr;
    return 0;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "diff";

    if (strcmp(mode, "normal") == 0) {
        const char *streams[2] = {
            "*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n",
            "+OK\r\n:123\r\n$3\r\nfoo\r\n",
        };
        const int expected_replies[2] = {1, 3};
        for (int i = 0; i < 2; i++) {
            HiredisVerifyCtx c0;
            int rc0 = run_hiredis_sched(SG_SCHED_ONESHOT, streams[i], strlen(streams[i]), 0, &c0);
            if (rc0 != 0 || c0.reply_count != expected_replies[i]) {
                return 1;
            }
        }
        return 0;
    }

    if (strcmp(mode, "pov") == 0 && argc > 2) {
        uint8_t *buf = NULL;
        size_t len = 0;
        if (read_file_bytes(argv[2], &buf, &len) != 0) return 3;
        HiredisVerifyCtx out;
        (void)run_hiredis_sched(SG_SCHED_ONESHOT, (const char *)buf, len, 0, &out);
        free(buf);
        return 0;
    }

    if (strcmp(mode, "pov_all") == 0 && argc > 2) {
        uint8_t *buf = NULL;
        size_t len = 0;
        if (read_file_bytes(argv[2], &buf, &len) != 0) return 3;
        const sg_schedule_t scheds[] = {
            SG_SCHED_ONESHOT, SG_SCHED_1BYTE, SG_SCHED_2BYTE, SG_SCHED_3BYTE,
            SG_SCHED_DELIM, SG_SCHED_ZERO_LEN, SG_SCHED_ABORT_HALF,
        };
        HiredisVerifyCtx out;
        for (size_t i = 0; i < sizeof(scheds) / sizeof(scheds[0]); i++) {
            (void)run_hiredis_sched(scheds[i], (const char *)buf, len, 0, &out);
        }
        memset(&out, 0, sizeof(out));
        out.digest = 14695981039346656037ULL;
        out.reader = redisReaderCreate();
        if (out.reader) {
            const char *complete = "*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n";
            (void)sg_run_reset_cycle(buf, len, (const uint8_t *)complete, strlen(complete), feed_cb, reset_cb, &out);
            redisReaderFree(out.reader);
        }
        free(buf);
        return 0;
    }

    if (strcmp(mode, "overflow_leak") == 0) {
        /* Exercises REAL hiredis createArrayObject SIZE_MAX overflow path under LSan.
         * Expects REDIS_ERR (oom) with ZERO leaked bytes.
         */
        const char *huge_arr = "*2305843009213693952\r\n";
        HiredisVerifyCtx out;
        (void)run_hiredis_sched(SG_SCHED_1BYTE, huge_arr, strlen(huge_arr), 1, &out);
        return 0;
    }

    if (strcmp(mode, "abort_half") == 0) {
        const char *partial = "*3\r\n$5\r\nhello\r\n$6\r\nworld!\r\n";
        const char *complete = "*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n";
        HiredisVerifyCtx out;
        (void)run_hiredis_sched(SG_SCHED_ABORT_HALF, partial, strlen(partial), 0, &out);

        memset(&out, 0, sizeof(out));
        out.digest = 14695981039346656037ULL;
        out.reader = redisReaderCreate();
        if (!out.reader) return 3;
        int rc = sg_run_reset_cycle(
            (const uint8_t *)partial, strlen(partial),
            (const uint8_t *)complete, strlen(complete),
            feed_cb, reset_cb, &out
        );
        redisReaderFree(out.reader);
        return (rc == 0 && out.reply_count == 1) ? 0 : 2;
    }

    if (strcmp(mode, "diff") == 0) {
        const char *resps[2] = {
            "*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n:42\r\n+OK\r\n$0\r\n\r\n",
            "*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n",
        };
        const int exp_counts[2] = {3, 1};
        for (int d = 0; d < 2; d++) {
            const char *resp = resps[d];
            size_t len = strlen(resp);
            HiredisVerifyCtx one, c1, c2, c3, cd, cz;
            int r0 = run_hiredis_sched(SG_SCHED_ONESHOT, resp, len, 0, &one);
            int r1 = run_hiredis_sched(SG_SCHED_1BYTE, resp, len, 0, &c1);
            int r2 = run_hiredis_sched(SG_SCHED_2BYTE, resp, len, 0, &c2);
            int r3 = run_hiredis_sched(SG_SCHED_3BYTE, resp, len, 0, &c3);
            int rd = run_hiredis_sched(SG_SCHED_DELIM, resp, len, 0, &cd);
            int rz = run_hiredis_sched(SG_SCHED_ZERO_LEN, resp, len, 0, &cz);
            HiredisVerifyCtx *all[] = {&c1, &c2, &c3, &cd, &cz};
            int rcs[] = {r1, r2, r3, rd, rz};
            if (r0 != 0 || one.reply_count != exp_counts[d]) return 2;
            for (int i = 0; i < 5; i++) {
                if (rcs[i] != r0 || all[i]->reply_count != one.reply_count || all[i]->digest != one.digest) {
                    fprintf(stderr, "DIFF_MISMATCH stream=%d sched=%d rc=%d replies=%d/%d\n",
                            d, i, rcs[i], all[i]->reply_count, one.reply_count);
                    return 2;
                }
            }
        }
        /* Malformed RESP should fail cleanly at protocol layer without ASan/LSan crash */
        const char *bad = "$5\r\nhi\r\n:badint\r\n";
        HiredisVerifyCtx bad_ctx;
        (void)run_hiredis_sched(SG_SCHED_1BYTE, bad, strlen(bad), 0, &bad_ctx);
        return 0;
    }

    return 1;
}
